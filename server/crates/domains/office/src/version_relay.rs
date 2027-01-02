//! P02 Stage A. Verify a bounded, ordered trace of main-file Office saves.
//! Only the reducers can grant access, lock the file or commit versions.
#![forbid(unsafe_code)]

use crate::{external_editor::MAX_FILE_BYTES, Launch};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

pub const MAX_SAVES: usize = 256;
const MAX_KEY_BYTES: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    pub tenant_id: i64,
    pub space: SpaceId,
    pub node: NodeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub id: VersionId,
    pub size: u64,
    pub sha256: Digest,
}

impl Version {
    fn valid(self) -> bool {
        (1..=MAX_FILE_BYTES).contains(&self.size) && self.sha256 != Digest([0; 32])
    }

    fn projected(p: &Launch) -> Result<Self, Error> {
        let version = Self {
            id: p
                .get("versionId")
                .and_then(|v| v.as_i64())
                .and_then(|n| VersionId::new(n).ok())
                .ok_or(Error::InvalidVersion)?,
            size: p
                .get("size")
                .and_then(|v| v.as_u64())
                .ok_or(Error::InvalidVersion)?,
            sha256: p
                .get("contentSha256")
                .and_then(|v| v.as_str())
                .and_then(|s| Digest::from_hex(s).ok())
                .ok_or(Error::InvalidVersion)?,
        };
        version
            .valid()
            .then_some(version)
            .ok_or(Error::InvalidVersion)
    }

    fn matches(self, size: u64, bytes: &[u8]) -> bool {
        self.valid() && self.size == size && self.sha256 == Digest(Sha256::digest(bytes).into())
    }
}

/// Trusted, live read and modify_content decision. Use the earliest expiry
/// of the launch, session lease and grant. All times are Unix seconds.
#[derive(Clone, Copy)]
pub struct Grant {
    pub file: File,
    pub actor: ActorId,
    pub expires_at: u64,
}

/// Resolve across all cohorts for the file. Free requires confirmed absence.
#[derive(Clone, Copy)]
pub enum FileLock<'a> {
    Blocked,
    Free,
    Held {
        file: File,
        session: &'a str,
        fence: i64,
        epoch: i64,
        sha256: Digest,
        expires_at: u64,
    },
}

/// Effective Drive checkout decision for this actor on main.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Checkout {
    Writable,
    SoftConflict,
    Blocked,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub grant: Option<Grant>,
    pub projection: &'a Launch,
    pub now: u64,
    pub lock: FileLock<'a>,
    pub presented_lock: Option<Digest>,
    pub checkout: Checkout,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidVersion,
    StaleProjection,
    LockMismatch,
    InvalidSave,
    Unconfirmed,
    ReplayMismatch,
    ResultMismatch,
    Full,
}

#[derive(Debug, PartialEq, Eq)]
struct Writer {
    file: File,
    actor: ActorId,
    provider: String,
    session: String,
    launch: String,
    fence: i64,
    acl_mode: String,
    acl_epoch: i64,
}

#[derive(Debug, PartialEq, Eq)]
struct LockPin {
    epoch: i64,
    sha256: Digest,
    expires_at: u64,
}

/// Keep the original pin even if a later projection reports a newer base.
#[derive(Debug, PartialEq, Eq)]
pub struct Edit {
    writer: Writer,
    base: Version,
    lock: Option<LockPin>,
}

impl Edit {
    pub fn base(&self) -> Version {
        self.base
    }
}

impl Live<'_> {
    fn writer(self, file: File) -> Result<Writer, Error> {
        let grant = self.grant.ok_or(Error::Denied)?;
        let p = self.projection;
        if grant.file != file
            || self.now >= grant.expires_at
            || p.get("canWrite").and_then(|v| v.as_bool()) != Some(true)
            || p.get("actorUserId").and_then(|v| v.as_i64()) != Some(grant.actor.get())
            || p.get("spaceId").and_then(|v| v.as_i64()) != Some(file.space.get())
            || p.get("fileNodeId").and_then(|v| v.as_i64()) != Some(file.node.get())
        {
            return Err(Error::Denied);
        }
        let uuid = |key: &str| {
            p.get(key)
                .and_then(|v| v.as_str())
                .filter(|s| s.len() == 36)
                .and_then(parse_nonzero_uuid)
                .ok_or(Error::Denied)
        };
        Ok(Writer {
            file,
            actor: grant.actor,
            provider: p
                .get("providerId")
                .and_then(|v| v.as_str())
                .filter(|s| {
                    (2..=64).contains(&s.len())
                        && s.starts_with(|c: char| c.is_ascii_lowercase())
                        && s.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'_' | b'-')
                        })
                })
                .ok_or(Error::Denied)?
                .to_owned(),
            session: uuid("sessionId")?,
            launch: uuid("launchId")?,
            fence: p
                .get("fenceGeneration")
                .and_then(|v| v.as_i64())
                .filter(|n| *n > 0)
                .ok_or(Error::Denied)?,
            acl_mode: p
                .get("aclMode")
                .and_then(|v| v.as_str())
                .filter(|s| matches!(*s, "legacy" | "shadow" | "acl"))
                .ok_or(Error::Denied)?
                .to_owned(),
            acl_epoch: p
                .get("aclEpoch")
                .and_then(|v| v.as_i64())
                .filter(|n| *n >= 0)
                .ok_or(Error::Denied)?,
        })
    }

    fn lock_pin(self, writer: &Writer) -> Result<Option<LockPin>, Error> {
        if self.checkout == Checkout::Blocked {
            return Err(Error::LockMismatch);
        }
        match self.lock {
            FileLock::Free if self.presented_lock.is_none() => Ok(None),
            FileLock::Held {
                file,
                session,
                fence,
                epoch,
                sha256,
                expires_at,
            } if file == writer.file
                && session.len() == 36
                && session == writer.session
                && fence == writer.fence
                && epoch > 0
                && sha256 != Digest([0; 32])
                && self.presented_lock == Some(sha256)
                && self.now < expires_at =>
            {
                Ok(Some(LockPin {
                    epoch,
                    sha256,
                    expires_at,
                }))
            }
            _ => Err(Error::LockMismatch),
        }
    }
}

/// A branch is the recoverable conflict copy. Only a main save has no branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub file: File,
    pub author: ActorId,
    pub base: VersionId,
    pub saved: Version,
    pub branch_id: Option<i64>,
}

/// Independently observed committed result and Drive head after this call.
/// Resolve the original author, parent and content from the saved version
/// even on replay. The current projection cannot supply those facts.
#[derive(Clone, Copy)]
pub struct Confirmation {
    pub receipt: Receipt,
    pub main_after: Version,
    pub replayed: bool,
}

struct Record {
    writer: Writer,
    key: Digest,
    receipt: Receipt,
}

pub struct VersionRelay {
    file: File,
    initial: Version,
    main: Version,
    last_time: u64,
    records: Vec<Record>,
}

impl VersionRelay {
    pub fn new(file: File, main: Version) -> Result<Self, Error> {
        if file.tenant_id <= 0 {
            return Err(Error::Denied);
        }
        if !main.valid() {
            return Err(Error::InvalidVersion);
        }
        Ok(Self {
            file,
            initial: main,
            main,
            last_time: 0,
            records: Vec::new(),
        })
    }

    fn authorize(&mut self, live: Live<'_>, expected: Option<&Writer>) -> Result<Writer, Error> {
        let writer = live.writer(self.file)?;
        if live.now < self.last_time || expected.is_some_and(|pinned| pinned != &writer) {
            return Err(Error::Denied);
        }
        self.last_time = live.now;
        Ok(writer)
    }

    pub fn open(&mut self, live: Live<'_>) -> Result<Edit, Error> {
        let writer = self.authorize(live, None)?;
        let lock = live.lock_pin(&writer)?;
        if Version::projected(live.projection)? != self.main {
            return Err(Error::StaleProjection);
        }
        Ok(Edit {
            writer,
            base: self.main,
            lock,
        })
    }

    fn known_main(&self, version: Version) -> bool {
        self.initial == version
            || self
                .records
                .iter()
                .any(|r| r.receipt.branch_id.is_none() && r.receipt.saved == version)
    }

    /// Supply the exact cohort operation key and submitted bytes. Failed or
    /// unknown commits have no confirmation. An unseen replay needs the
    /// original commit evidence before it can be verified.
    pub fn verify_save(
        &mut self,
        live: Live<'_>,
        edit: &Edit,
        key: &str,
        bytes: &[u8],
        confirmed: Option<Confirmation>,
    ) -> Result<Receipt, Error> {
        let writer = self.authorize(live, Some(&edit.writer))?;
        let observed = Version::projected(live.projection)?;
        if observed.id < edit.base.id || !self.known_main(edit.base) || !self.known_main(observed) {
            return Err(Error::StaleProjection);
        }
        let size = u64::try_from(bytes.len()).map_err(|_| Error::InvalidSave)?;
        if !(1..=MAX_FILE_BYTES).contains(&size)
            || !(1..=MAX_KEY_BYTES).contains(&key.len())
            || key.trim().is_empty()
            || key.contains('\0')
        {
            return Err(Error::InvalidSave);
        }
        let confirmed = confirmed.ok_or(Error::Unconfirmed)?;
        let key = Digest(Sha256::digest(key.as_bytes()).into());
        let prior = self
            .records
            .iter()
            .find(|r| r.writer.session == writer.session && r.key == key);
        let receipt = confirmed.receipt;
        // V013 may replay after the session base advanced. This is a read of
        // an existing result, never a second write or a move back to that head.
        if let Some(record) = prior {
            if record.writer != writer
                || record.receipt.base != edit.base.id
                || !confirmed.replayed
                || confirmed.main_after != self.main
                || receipt != record.receipt
                || !receipt.saved.matches(size, bytes)
            {
                return Err(Error::ReplayMismatch);
            }
            return Ok(record.receipt);
        }
        if confirmed.replayed {
            return Err(Error::ReplayMismatch);
        }
        if live.lock_pin(&writer)? != edit.lock {
            return Err(Error::LockMismatch);
        }
        if self.records.len() >= MAX_SAVES {
            return Err(Error::Full);
        }
        let conflict = edit.base != self.main || live.checkout == Checkout::SoftConflict;
        let next = if conflict { self.main } else { receipt.saved };
        if receipt.file != self.file
            || receipt.author != writer.actor
            || receipt.base != edit.base.id
            || receipt.branch_id.is_some() != conflict
            || receipt.branch_id.is_some_and(|id| id <= 0)
            || confirmed.main_after != next
            || receipt.saved.id <= edit.base.id
            || self.records.iter().any(|r| {
                r.receipt.saved.id == receipt.saved.id
                    || (conflict && r.receipt.branch_id == receipt.branch_id)
            })
            || !receipt.saved.matches(size, bytes)
        {
            return Err(Error::ResultMismatch);
        }
        self.records.push(Record {
            writer,
            key,
            receipt,
        });
        self.main = next;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests;
