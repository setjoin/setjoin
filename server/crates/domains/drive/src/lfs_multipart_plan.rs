//! In-memory Git LFS multipart staging. Keep one plan per server-assigned
//! upload ID. Receipts come from that staging session and may arrive in any
//! order. Only an ordered read of the staged bytes can verify the whole OID.
//! The caller owns storage, live Drive authorization and atomic publication.
#![forbid(unsafe_code)]

use crate::{
    git_blob_gc_plan::BlobDigest,
    lfs_pointer::{LfsPointer, EMPTY_OID, MAX_OBJECT_BYTES},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest, OperationId},
};
use sha2::{Digest as _, Sha256};

/// S3 permits a short last part, including a single short part.
pub const MIN_PART_BYTES: u64 = 5 << 20;
pub const MAX_PART_BYTES: u64 = MAX_OBJECT_BYTES;
pub const MAX_PARTS: u64 = MAX_OBJECT_BYTES.div_ceil(MIN_PART_BYTES);
pub const MAX_ETAG_BYTES: usize = 128;
pub const MAX_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadError {
    InvalidUploadId,
    InvalidOid,
    InvalidSize,
    InvalidPartSize,
    InvalidExpiry,
    AuthorityLost,
    Expired,
    Aborted,
    Completed,
    OutOfRange,
    DuplicatePart,
    InvalidEtag,
    PartLengthMismatch,
    PartHashMismatch,
    MissingParts,
    ObjectLengthMismatch,
    ObjectHashMismatch,
}

/// Fresh trusted Drive write authority and Unix time for one operation.
/// Supply None on revocation or when current authority cannot be established.
#[derive(Debug, Clone, Copy)]
pub struct UploadAccess {
    pub current: Option<AuthorityKey>,
    pub now_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PartReceipt {
    /// Opaque, unquoted storage token, independent of the content checksum.
    pub etag: String,
    pub sha256: BlobDigest,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PlannedPart {
    pub number: u32,
    pub offset: u64,
    pub length: u64,
    pub receipt: Option<PartReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    Active,
    Aborted,
    Expired,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcReference {
    /// Include in git_blob_gc_plan::GcRoots::in_flight_uploads.
    InFlight(BlobDigest),
    /// Reconcile only this staging session. Other uploads, pointers and
    /// holds may still protect the same digest from global blob GC.
    Expired {
        upload_id: OperationId,
        oid: BlobDigest,
        expires_at_secs: u64,
    },
}

pub struct MultipartUpload {
    upload_id: OperationId,
    authority: AuthorityKey,
    expires_at_secs: u64,
    state: UploadState,
    object: LfsPointer,
    oid: BlobDigest,
    parts: Vec<PlannedPart>,
}

impl MultipartUpload {
    /// Empty objects use the basic transfer. The fixed deadline never slides
    /// on resume. All ranges are derived here and immutable to the caller.
    pub fn new(
        upload_id: OperationId,
        access: UploadAccess,
        oid: &str,
        size: u64,
        part_bytes: u64,
        ttl_secs: u64,
    ) -> Result<Self, UploadError> {
        let authority = access
            .current
            .filter(|key| key.generation.0 != 0 && matches!(key.scope, ResourceScope::Drive(_)))
            .ok_or(UploadError::AuthorityLost)?;
        if upload_id.0 == [0; 16] {
            return Err(UploadError::InvalidUploadId);
        }
        // LfsPointer::new normalizes case. Reject noncanonical input first.
        let digest = Digest::from_hex(oid).map_err(|_| UploadError::InvalidOid)?;
        if digest.0 == [0; 32] {
            return Err(UploadError::InvalidOid);
        }
        if oid == EMPTY_OID || !(1..=MAX_OBJECT_BYTES).contains(&size) {
            return Err(UploadError::InvalidSize);
        }
        if !(MIN_PART_BYTES..=MAX_PART_BYTES).contains(&part_bytes) {
            return Err(UploadError::InvalidPartSize);
        }
        let expires_at_secs = access
            .now_secs
            .checked_add(ttl_secs)
            .filter(|_| (1..=MAX_TTL_SECS).contains(&ttl_secs))
            .ok_or(UploadError::InvalidExpiry)?;

        // At most MAX_PARTS slots, even when the final part is one byte.
        let mut parts = Vec::new();
        let mut offset = 0u64;
        while offset < size {
            let length = size
                .checked_sub(offset)
                .ok_or(UploadError::InvalidSize)?
                .min(part_bytes);
            let number = u32::try_from(parts.len())
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(UploadError::InvalidSize)?;
            parts.push(PlannedPart {
                number,
                offset,
                length,
                receipt: None,
            });
            offset = offset.checked_add(length).ok_or(UploadError::InvalidSize)?;
        }
        Ok(Self {
            upload_id,
            authority,
            expires_at_secs,
            state: UploadState::Active,
            object: LfsPointer::new(oid, size).map_err(|_| UploadError::InvalidOid)?,
            oid: digest.0,
            parts,
        })
    }

    pub fn state(&self) -> UploadState {
        self.state
    }

    fn expire(&mut self, now_secs: u64) {
        if self.state != UploadState::Completed && now_secs >= self.expires_at_secs {
            self.state = UploadState::Expired;
        }
    }

    fn check_access(&mut self, access: UploadAccess) -> Result<(), UploadError> {
        self.expire(access.now_secs);
        match self.state {
            UploadState::Completed => return Err(UploadError::Completed),
            UploadState::Aborted => return Err(UploadError::Aborted),
            UploadState::Expired => return Err(UploadError::Expired),
            UploadState::Active => {}
        }
        if !access
            .current
            .is_some_and(|key| self.authority.check_current(key).is_ok())
        {
            self.state = UploadState::Aborted;
            return Err(UploadError::AuthorityLost);
        }
        Ok(())
    }

    /// Upload only slots without receipts. The same ordering supplies the
    /// storage completion manifest once every slot has an ETag.
    pub fn resume(&mut self, access: UploadAccess) -> Result<&[PlannedPart], UploadError> {
        self.check_access(access)?;
        Ok(&self.parts)
    }

    pub fn abort(&mut self, access: UploadAccess) -> Result<(), UploadError> {
        self.check_access(access)?;
        self.state = UploadState::Aborted;
        Ok(())
    }

    /// Verify the bytes acknowledged by storage before installing a receipt.
    /// A rejected part leaves its slot untouched and can be retried.
    pub fn record_part(
        &mut self,
        access: UploadAccess,
        number: u32,
        bytes: &[u8],
        etag: &str,
        sha256: &str,
    ) -> Result<(), UploadError> {
        self.check_access(access)?;
        let part = self
            .parts
            .iter_mut()
            .find(|part| part.number == number)
            .ok_or(UploadError::OutOfRange)?;
        if part.receipt.is_some() {
            return Err(UploadError::DuplicatePart);
        }
        if u64::try_from(bytes.len()) != Ok(part.length) {
            return Err(UploadError::PartLengthMismatch);
        }
        if !(1..=MAX_ETAG_BYTES).contains(&etag.len())
            || !etag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(UploadError::InvalidEtag);
        }
        let expected = Digest::from_hex(sha256).map_err(|_| UploadError::PartHashMismatch)?;
        let actual: BlobDigest = Sha256::digest(bytes).into();
        if actual != expected.0 {
            return Err(UploadError::PartHashMismatch);
        }
        part.receipt = Some(PartReceipt {
            etag: etag.to_owned(),
            sha256: actual,
        });
        Ok(())
    }

    /// Read back one staged part per item in part-number order. Consume at
    /// most MAX_PARTS + 1 items, retaining no payloads. A gap is resumable.
    /// An integrity failure after all receipts arrived requires fresh staging.
    pub fn complete(
        &mut self,
        access: UploadAccess,
        staged: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<LfsPointer, UploadError> {
        self.check_access(access)?;
        if self.parts.iter().any(|part| part.receipt.is_none()) {
            return Err(UploadError::MissingParts);
        }
        self.state = UploadState::Aborted;
        let mut staged = staged.into_iter();
        let mut whole = Sha256::new();
        let mut total = 0u64;
        for part in &self.parts {
            let receipt = part.receipt.as_ref().ok_or(UploadError::MissingParts)?;
            let item = staged.next().ok_or(UploadError::ObjectLengthMismatch)?;
            let bytes = item.as_ref();
            let length =
                u64::try_from(bytes.len()).map_err(|_| UploadError::ObjectLengthMismatch)?;
            if part.offset != total || length != part.length {
                return Err(UploadError::ObjectLengthMismatch);
            }
            total = total
                .checked_add(length)
                .ok_or(UploadError::ObjectLengthMismatch)?;
            let digest: BlobDigest = Sha256::digest(bytes).into();
            if digest != receipt.sha256 {
                return Err(UploadError::PartHashMismatch);
            }
            whole.update(bytes);
        }
        if total != self.object.size || staged.next().is_some() {
            return Err(UploadError::ObjectLengthMismatch);
        }
        let digest: BlobDigest = whole.finalize().into();
        if digest != self.oid {
            return Err(UploadError::ObjectHashMismatch);
        }
        self.state = UploadState::Completed;
        Ok(self.object.clone())
    }

    /// Trusted GC snapshot. Expiry fences subsequent writes even if the clock
    /// rolls back. Aborted sessions still need cleanup if staging survived.
    pub fn gc_reference(&mut self, now_secs: u64) -> Option<GcReference> {
        self.expire(now_secs);
        match self.state {
            UploadState::Active => Some(GcReference::InFlight(self.oid)),
            UploadState::Expired => Some(GcReference::Expired {
                upload_id: self.upload_id,
                oid: self.oid,
                expires_at_secs: self.expires_at_secs,
            }),
            UploadState::Completed | UploadState::Aborted => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use UploadError::*;

    const ID: OperationId = OperationId([7; 16]);
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn access() -> UploadAccess {
        UploadAccess {
            current: Some(AuthorityKey {
                actor: ActorId::new(1).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
                generation: Generation(3),
            }),
            now_secs: 100,
        }
    }

    fn plan(oid: &str, size: u64, part: u64) -> Result<MultipartUpload, UploadError> {
        MultipartUpload::new(ID, access(), oid, size, part, 10)
    }

    fn single() -> MultipartUpload {
        plan(ABC, 3, MIN_PART_BYTES).unwrap()
    }

    #[test]
    fn rejects_noncanonical_oids_and_invalid_bounds_before_planning() {
        for oid in [
            "0".repeat(64),
            ABC.to_uppercase(),
            format!("sha256:{ABC}"),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
        ] {
            assert_eq!(plan(&oid, 3, MIN_PART_BYTES).err(), Some(InvalidOid));
        }
        assert_eq!(plan(EMPTY_OID, 1, MIN_PART_BYTES).err(), Some(InvalidSize));
        for size in [0, MAX_OBJECT_BYTES + 1, u64::MAX] {
            assert_eq!(plan(ABC, size, MIN_PART_BYTES).err(), Some(InvalidSize));
        }
        for part in [0, MIN_PART_BYTES - 1, MAX_PART_BYTES + 1, u64::MAX] {
            assert_eq!(plan(ABC, 3, part).err(), Some(InvalidPartSize));
        }
        for (now_secs, ttl) in [(100, 0), (100, MAX_TTL_SECS + 1), (u64::MAX, 1)] {
            let at = UploadAccess {
                now_secs,
                ..access()
            };
            assert_eq!(
                MultipartUpload::new(ID, at, ABC, 3, MIN_PART_BYTES, ttl).err(),
                Some(InvalidExpiry)
            );
        }
        assert_eq!(
            MultipartUpload::new(OperationId([0; 16]), access(), ABC, 3, MIN_PART_BYTES, 1).err(),
            Some(InvalidUploadId)
        );
    }

    #[test]
    fn ranges_cover_exact_multiples_and_short_tails_without_empty_slots() {
        for size in [
            1,
            MIN_PART_BYTES - 1,
            MIN_PART_BYTES,
            MIN_PART_BYTES + 1,
            MAX_OBJECT_BYTES,
        ] {
            for width in [MIN_PART_BYTES, MIN_PART_BYTES + 1, MAX_PART_BYTES] {
                let mut upload = plan(ABC, size, width).unwrap();
                let parts = upload.resume(access()).unwrap();
                assert_eq!(parts.len() as u64, size.div_ceil(width));
                assert!(parts.len() as u64 <= MAX_PARTS);
                let mut end = 0;
                for (index, part) in parts.iter().enumerate() {
                    assert_eq!(part.number as usize, index + 1);
                    assert_eq!(part.offset, end);
                    assert_eq!(part.length, width.min(size - end));
                    assert!(part.length > 0 && part.receipt.is_none());
                    end += part.length;
                }
                assert_eq!(end, size);
            }
        }
    }

    #[test]
    fn resume_out_of_order_and_finish_only_after_the_gap_is_filled() {
        let head = vec![42; MIN_PART_BYTES as usize];
        let head_hash = format!("{:x}", Sha256::digest(&head));
        let oid = format!(
            "{:x}",
            Sha256::new()
                .chain_update(&head)
                .chain_update(b"abc")
                .finalize()
        );
        let mut upload = plan(&oid, MIN_PART_BYTES + 3, MIN_PART_BYTES).unwrap();
        upload
            .record_part(access(), 2, b"abc", "tail-1", ABC)
            .unwrap();
        assert_eq!(upload.complete(access(), [b"abc"]), Err(MissingParts));
        let parts = upload.resume(access()).unwrap();
        assert!(parts[0].receipt.is_none());
        let tail = parts[1].receipt.as_ref().unwrap();
        assert_eq!(tail.etag, "tail-1");
        assert_eq!(tail.sha256, Digest::from_hex(ABC).unwrap().0);
        upload
            .record_part(access(), 1, &head, "head", &head_hash)
            .unwrap();
        let pointer = upload
            .complete(access(), [head.as_slice(), b"abc"])
            .unwrap();
        assert_eq!(pointer.s3_key(), oid);
        assert_eq!(pointer.size, MIN_PART_BYTES + 3);
        assert_eq!(upload.state(), UploadState::Completed);
        assert_eq!(upload.abort(access()), Err(Completed));
        assert_eq!(upload.complete(access(), [b"abc"]), Err(Completed));
        assert_eq!(upload.gc_reference(u64::MAX), None);
    }

    #[test]
    fn invalid_parts_are_retryable_and_duplicates_never_replace_receipts() {
        let mut upload = single();
        for number in [0, 2, u32::MAX] {
            assert_eq!(
                upload.record_part(access(), number, b"abc", "ok", ABC),
                Err(OutOfRange)
            );
        }
        for bytes in [b"".as_slice(), b"ab", b"abcd"] {
            assert_eq!(
                upload.record_part(access(), 1, bytes, "ok", ABC),
                Err(PartLengthMismatch)
            );
        }
        for etag in [
            "",
            "a\r\nb",
            "\"a\"",
            "../a",
            "a b",
            &"x".repeat(MAX_ETAG_BYTES + 1),
        ] {
            assert_eq!(
                upload.record_part(access(), 1, b"abc", etag, ABC),
                Err(InvalidEtag)
            );
        }
        for hash in ["bad", &ABC.to_uppercase(), &"0".repeat(64)] {
            assert_eq!(
                upload.record_part(access(), 1, b"abc", "ok", hash),
                Err(PartHashMismatch)
            );
        }
        upload.record_part(access(), 1, b"abc", "ok", ABC).unwrap();
        for etag in ["ok", "other"] {
            assert_eq!(
                upload.record_part(access(), 1, b"abc", etag, ABC),
                Err(DuplicatePart)
            );
        }
        assert_eq!(
            upload.resume(access()).unwrap()[0]
                .receipt
                .as_ref()
                .unwrap()
                .etag,
            "ok"
        );
        assert!(upload.complete(access(), [b"abc"]).is_ok());
    }

    #[test]
    fn final_read_checks_exact_length_each_receipt_and_the_whole_object() {
        for staged in [vec![], vec![&b"ab"[..]], vec![b"abcd"], vec![b"abc", b"d"]] {
            let mut upload = single();
            upload.record_part(access(), 1, b"abc", "ok", ABC).unwrap();
            assert_eq!(upload.complete(access(), staged), Err(ObjectLengthMismatch));
            assert_eq!(upload.resume(access()), Err(Aborted));
        }
        let mut upload = single();
        upload.record_part(access(), 1, b"abc", "ok", ABC).unwrap();
        assert_eq!(upload.complete(access(), [b"abd"]), Err(PartHashMismatch));
        let mut wrong_oid = plan(&"1".repeat(64), 3, MIN_PART_BYTES).unwrap();
        wrong_oid
            .record_part(access(), 1, b"abc", "ok", ABC)
            .unwrap();
        assert_eq!(
            wrong_oid.complete(access(), [b"abc"]),
            Err(ObjectHashMismatch)
        );
        assert_eq!(wrong_oid.state(), UploadState::Aborted);
    }

    #[test]
    fn zero_generation_cannot_start_multipart_staging() {
        let mut invalid = access();
        invalid.current.as_mut().unwrap().generation = Generation(0);
        assert_eq!(
            MultipartUpload::new(ID, invalid, ABC, 3, MIN_PART_BYTES, 10).err(),
            Some(AuthorityLost)
        );
    }

    #[test]
    fn lost_authority_fences_all_operations_even_after_restoration() {
        let key = access().current.unwrap();
        let user = AuthorityKey {
            scope: ResourceScope::User(key.actor),
            ..key
        };
        for current in [
            None,
            Some(user),
            Some(AuthorityKey {
                actor: ActorId::new(9).unwrap(),
                ..key
            }),
            Some(AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(9).unwrap()),
                ..key
            }),
            Some(AuthorityKey {
                generation: Generation(4),
                ..key
            }),
        ] {
            let lost = UploadAccess {
                current,
                ..access()
            };
            if current.is_none() || current == Some(user) {
                assert_eq!(
                    MultipartUpload::new(ID, lost, ABC, 3, MIN_PART_BYTES, 1).err(),
                    Some(AuthorityLost)
                );
            }
            let mut upload = single();
            assert_eq!(upload.resume(lost), Err(AuthorityLost));
            assert_eq!(upload.resume(access()), Err(Aborted));
            let mut upload = single();
            assert_eq!(
                upload.record_part(lost, 1, b"abc", "ok", ABC),
                Err(AuthorityLost)
            );
            assert_eq!(
                upload.record_part(access(), 1, b"abc", "ok", ABC),
                Err(Aborted)
            );
            let mut upload = single();
            upload.record_part(access(), 1, b"abc", "ok", ABC).unwrap();
            assert_eq!(upload.complete(lost, [b"abc"]), Err(AuthorityLost));
            assert_eq!(upload.complete(access(), [b"abc"]), Err(Aborted));
        }
    }

    #[test]
    fn gc_exports_only_expired_staging_and_never_reopens_a_session() {
        let oid = Digest::from_hex(ABC).unwrap().0;
        let expired = Some(GcReference::Expired {
            upload_id: ID,
            oid,
            expires_at_secs: 110,
        });
        let mut upload = single();
        assert_eq!(upload.gc_reference(109), Some(GcReference::InFlight(oid)));
        assert_eq!(upload.gc_reference(110), expired);
        assert_eq!(upload.resume(access()), Err(Expired));
        assert_eq!(upload.gc_reference(100), expired);
        let mut aborted = single();
        aborted.abort(access()).unwrap();
        assert_eq!(aborted.resume(access()), Err(Aborted));
        assert_eq!(aborted.gc_reference(109), None);
        assert_eq!(aborted.gc_reference(110), expired);
        let mut pending = single();
        pending.record_part(access(), 1, b"abc", "ok", ABC).unwrap();
        let late = UploadAccess {
            now_secs: 110,
            ..access()
        };
        assert_eq!(pending.complete(late, [b"abc"]), Err(Expired));
        assert_eq!(pending.gc_reference(111), expired);
        assert_eq!(
            single().record_part(late, 1, b"abc", "ok", ABC),
            Err(Expired)
        );
    }
}
