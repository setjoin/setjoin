//! F08 Drive on-demand cache model. The host supplies authenticated scope,
//! cloud metadata, trusted epoch milliseconds and available staging space.
//! Only the record survives a session restart. The buffers here model private
//! cache slots in memory. The model performs no filesystem or network I/O.

pub use crate::conflict::{ObjectId, Scope};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CacheError {
    #[error("account or space mismatch")]
    WrongScope,
    #[error("invalid cloud metadata or stale version")]
    InvalidMetadata,
    #[error("access revoked or expired")]
    AccessDenied,
    #[error("download required")]
    CloudOnly,
    #[error("transfer or handle is no longer current")]
    Stale,
    #[error("file is in use")]
    Busy,
    #[error("file has unsynced edits")]
    Dirty,
    #[error("unpin before freeing space")]
    Pinned,
    #[error("insufficient space for staging")]
    DiskFull,
    #[error("content does not match the cloud size and SHA-256")]
    Integrity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudFile {
    pub scope: Scope,
    pub object_id: ObjectId,
    /// Display metadata only. Never resolve this as a local path.
    pub filename: String,
    pub version: u64,
    pub size: u64,
    pub sha256: [u8; 32],
}

impl CloudFile {
    fn validate(&self, scope: &Scope) -> Result<(), CacheError> {
        if &self.scope != scope {
            return Err(CacheError::WrongScope);
        }
        if scope.account_id.trim().is_empty()
            || scope.space_id.trim().is_empty()
            || self.object_id.0.trim().is_empty()
            || self.filename.trim().is_empty()
        {
            return Err(CacheError::InvalidMetadata);
        }
        Ok(())
    }

    fn verify(&self, bytes: &[u8]) -> Result<(), CacheError> {
        if bytes.len() as u64 != self.size {
            return Err(CacheError::Integrity);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if digest != self.sha256 {
            return Err(CacheError::Integrity);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    CloudOnly,
    Hydrating { received: u64 },
    Hydrated,
    Pinned,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Listing<'a> {
    pub cloud: &'a CloudFile,
    pub state: State,
    /// A refresh can leave a previous, verified version available offline.
    pub local_version: Option<u64>,
    pub pinned: bool,
    pub dirty: bool,
}

/// Opaque identity for callbacks. A late completion cannot commit a retry.
#[derive(Debug)]
pub struct Download(Arc<()>);

/// Dropping the last handle releases the file. Handles never own any bytes.
#[derive(Debug)]
pub struct ReadHandle(Arc<()>);

struct Staging {
    id: Arc<()>,
    bytes: Zeroizing<Vec<u8>>,
}

struct LocalCopy {
    manifest: CloudFile,
    bytes: Zeroizing<Vec<u8>>,
    pinned: bool,
    readers: Arc<()>,
}

/// Persistent portion of a single scoped object's cache. Unsynced edits live
/// in the host's working copy, separate from these verified cloud bytes.
pub struct FileRecord {
    cloud: CloudFile,
    local: Option<LocalCopy>,
    dirty: bool,
    expires_at_ms: Option<u64>,
}

impl FileRecord {
    pub fn placeholder(
        scope: &Scope,
        cloud: CloudFile,
        expires_at_ms: u64,
    ) -> Result<Self, CacheError> {
        cloud.validate(scope)?;
        Ok(Self {
            cloud,
            local: None,
            dirty: false,
            expires_at_ms: Some(expires_at_ms),
        })
    }

    /// Bind one host session to the authenticated account and space.
    pub fn session(&mut self, scope: &Scope) -> Result<FileSession<'_>, CacheError> {
        self.cloud.validate(scope)?;
        Ok(FileSession {
            record: self,
            staging: None,
        })
    }

    fn check_replaceable(&self) -> Result<(), CacheError> {
        if self.dirty {
            return Err(CacheError::Dirty);
        }
        if self
            .local
            .as_ref()
            .is_some_and(|copy| Arc::strong_count(&copy.readers) > 1)
        {
            return Err(CacheError::Busy);
        }
        Ok(())
    }
}

/// Dropping this session (including a simulated crash) discards staging.
/// Start another session on the record to recover the last committed copy.
pub struct FileSession<'a> {
    record: &'a mut FileRecord,
    staging: Option<Staging>,
}

impl FileSession<'_> {
    /// Terminal for this record, including across restart and clock rollback.
    pub fn revoke(&mut self) {
        self.record.expires_at_ms = None;
        self.staging = None;
        self.record.local = None;
    }

    fn authorize(&mut self, now_ms: u64) -> Result<(), CacheError> {
        if self.record.expires_at_ms.is_some_and(|end| now_ms < end) {
            return Ok(());
        }
        self.revoke();
        Err(CacheError::AccessDenied)
    }

    pub fn listing(&mut self, now_ms: u64) -> Result<Listing<'_>, CacheError> {
        self.authorize(now_ms)?;
        let local = self.record.local.as_ref();
        let pinned = local.is_some_and(|copy| copy.pinned);
        let state = match &self.staging {
            Some(stage) => State::Hydrating {
                received: stage.bytes.len() as u64,
            },
            None if pinned => State::Pinned,
            None if local.is_some() => State::Hydrated,
            None => State::CloudOnly,
        };
        Ok(Listing {
            cloud: &self.record.cloud,
            state,
            local_version: local.map(|copy| copy.manifest.version),
            pinned,
            dirty: self.record.dirty,
        })
    }

    /// Advancing the cloud head invalidates callbacks for the old manifest,
    /// but the offline copy keeps its own identity until successful promotion.
    pub fn update_cloud(&mut self, now_ms: u64, cloud: CloudFile) -> Result<(), CacheError> {
        self.authorize(now_ms)?;
        let old = &self.record.cloud;
        cloud.validate(&old.scope)?;
        if cloud.object_id != old.object_id || cloud.version <= old.version {
            return Err(CacheError::InvalidMetadata);
        }
        self.staging = None;
        self.record.cloud = cloud;
        Ok(())
    }

    pub fn begin(&mut self, now_ms: u64) -> Result<Download, CacheError> {
        self.authorize(now_ms)?;
        self.record.check_replaceable()?;
        if self.staging.is_some() {
            return Err(CacheError::Busy);
        }
        let id = Arc::new(());
        self.staging = Some(Staging {
            id: Arc::clone(&id),
            bytes: Zeroizing::new(Vec::new()),
        });
        Ok(Download(id))
    }

    fn take_transfer(&mut self, now_ms: u64, id: &Download) -> Result<Staging, CacheError> {
        self.authorize(now_ms)?;
        self.staging
            .take_if(|stage| Arc::ptr_eq(&stage.id, &id.0))
            .ok_or(CacheError::Stale)
    }

    /// Append in order using the space available at this write. Failure
    /// abandons the attempt even if the prior chunk reached the declared size.
    pub fn append(
        &mut self,
        now_ms: u64,
        id: &Download,
        chunk: &[u8],
        free_bytes: u64,
    ) -> Result<(), CacheError> {
        let mut stage = self.take_transfer(now_ms, id)?;
        let len = chunk.len() as u64;
        let received = stage.bytes.len() as u64;
        if len > self.record.cloud.size.saturating_sub(received) {
            return Err(CacheError::Integrity);
        }
        if len > free_bytes || stage.bytes.try_reserve(chunk.len()).is_err() {
            return Err(CacheError::DiskFull);
        }
        stage.bytes.extend_from_slice(chunk);
        self.staging = Some(stage);
        Ok(())
    }

    pub fn cancel(&mut self, now_ms: u64, id: &Download) -> Result<(), CacheError> {
        self.take_transfer(now_ms, id)?;
        Ok(())
    }

    pub fn finish(&mut self, now_ms: u64, id: &Download) -> Result<(), CacheError> {
        let stage = self.take_transfer(now_ms, id)?;
        // Readers or edits may have arrived since begin. Only the final
        // assignment below can replace a previously committed copy.
        self.record.check_replaceable()?;
        self.record.cloud.verify(&stage.bytes)?;
        let pinned = self.record.local.as_ref().is_some_and(|copy| copy.pinned);
        self.record.local = Some(LocalCopy {
            manifest: self.record.cloud.clone(),
            bytes: stage.bytes,
            pinned,
            readers: Arc::new(()),
        });
        Ok(())
    }

    fn local(&mut self, now_ms: u64) -> Result<&mut LocalCopy, CacheError> {
        self.authorize(now_ms)?;
        self.record.local.as_mut().ok_or(CacheError::CloudOnly)
    }

    /// Opening never initiates network I/O. On CloudOnly, the host can
    /// download and retry. Verify the complete immutable copy before use.
    pub fn open(&mut self, now_ms: u64) -> Result<ReadHandle, CacheError> {
        let copy = self.local(now_ms)?;
        copy.manifest.verify(&copy.bytes)?;
        Ok(ReadHandle(Arc::clone(&copy.readers)))
    }

    pub fn read(&mut self, now_ms: u64, handle: &ReadHandle) -> Result<&[u8], CacheError> {
        let copy = self.local(now_ms)?;
        if !Arc::ptr_eq(&copy.readers, &handle.0) {
            return Err(CacheError::Stale);
        }
        Ok(&copy.bytes)
    }

    pub fn set_pinned(&mut self, now_ms: u64, pinned: bool) -> Result<(), CacheError> {
        self.local(now_ms)?.pinned = pinned;
        Ok(())
    }

    /// The host clears this only after the working copy is synced.
    pub fn set_dirty(&mut self, now_ms: u64, dirty: bool) -> Result<(), CacheError> {
        self.authorize(now_ms)?;
        self.record.dirty = dirty;
        Ok(())
    }

    /// Idempotent local eviction. The cloud record is never removed.
    pub fn dehydrate(&mut self, now_ms: u64) -> Result<(), CacheError> {
        self.authorize(now_ms)?;
        self.record.check_replaceable()?;
        if self.staging.is_some() {
            return Err(CacheError::Busy);
        }
        if self.record.local.as_ref().is_some_and(|copy| copy.pinned) {
            return Err(CacheError::Pinned);
        }
        self.record.local = None;
        Ok(())
    }
}
