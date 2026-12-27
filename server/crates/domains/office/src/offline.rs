//! In-memory model of a single pinned Office document and its local write journal.
//! The trusted host supplies current access on every operation. Only P02 can save.
#![forbid(unsafe_code)]

use std::time::SystemTime;

use setjoin_contracts::ids::{ActorId, Digest, MailboxId, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

use crate::Launch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub user_id: ActorId,
    pub account_id: MailboxId,
}

/// Explicit offline permission for one version, independent of WOPI write access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub owner: Owner,
    pub space_id: SpaceId,
    pub node_id: NodeId,
    pub version_id: VersionId,
    pub expires_at: SystemTime,
}

/// Current offline decision for this copy. Use Denied if unknown.
#[derive(Clone, Copy)]
pub enum Policy {
    Denied,
    Revoked,
    Allowed(Grant),
}

/// Trusted host inputs, independent of the cache and renderer.
#[derive(Clone, Copy)]
pub struct Access {
    pub active: Owner,
    pub now: SystemTime,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub base_version: VersionId,
    pub server_version: VersionId,
    pub base_sha256: Digest,
    pub local_sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    WrongOwner,
    Expired,
    Revoked,
    InvalidProjection,
    Integrity,
    DiskFull,
    PendingWrite,
    NoPendingWrite,
    NoChanges,
    Conflict(Conflict),
}

impl Access {
    fn grant(self) -> Result<Grant, Error> {
        match self.policy {
            Policy::Denied => Err(Error::Denied),
            Policy::Revoked => Err(Error::Revoked),
            Policy::Allowed(g) if g.owner != self.active => Err(Error::WrongOwner),
            Policy::Allowed(g) if self.now >= g.expires_at => Err(Error::Expired),
            Policy::Allowed(g) => Ok(g),
        }
    }
}

impl Grant {
    fn version(self, launch: &Launch) -> Result<VersionId, Error> {
        if launch.actor_user_id() != Some(self.owner.user_id)
            || launch["spaceId"] != self.space_id.get()
            || launch["fileNodeId"] != self.node_id.get()
            || launch["canWrite"] != true
        {
            return Err(Error::InvalidProjection);
        }
        launch["versionId"]
            .as_i64()
            .and_then(|id| VersionId::new(id).ok())
            .ok_or(Error::InvalidProjection)
    }
}

// Never derive Debug for containers of document bytes.
pub struct Snapshot {
    pub bytes: Vec<u8>,
    pub sha256: Digest,
}

impl Snapshot {
    fn digest(bytes: &[u8]) -> Digest {
        Digest(Sha256::digest(bytes).into())
    }

    fn verify(&self) -> Result<(), Error> {
        if self.sha256 != Self::digest(&self.bytes) {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn check_projection(launch: &Launch, size: usize, digest: Digest) -> Result<(), Error> {
        if launch["size"] != size
            || launch["contentSha256"]
                .as_str()
                .and_then(|s| Digest::from_hex(s).ok())
                != Some(digest)
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

pub struct Preview<'a> {
    pub grant: Grant,
    pub base: &'a Snapshot,
    pub local: Option<&'a Snapshot>,
}

pub struct Upload<'a> {
    pub expected_base: VersionId,
    pub edit: &'a Snapshot,
}

enum State {
    Ready,
    Staged(Snapshot),
    Conflict(Conflict),
    Revoked,
    Expired,
}

pub struct OfflineCopy {
    grant: Grant,
    base: Snapshot,
    local: Option<Snapshot>,
    state: State,
}

impl OfflineCopy {
    pub fn admit(access: Access, launch: &Launch, bytes: &[u8]) -> Result<Self, Error> {
        let grant = access.grant()?;
        if grant.version(launch)? != grant.version_id {
            return Err(Error::InvalidProjection);
        }
        let sha256 = Snapshot::digest(bytes);
        Snapshot::check_projection(launch, bytes.len(), sha256)?;
        Ok(Self {
            grant,
            base: Snapshot {
                bytes: bytes.to_vec(),
                sha256,
            },
            local: None,
            state: State::Ready,
        })
    }

    // Check the active owner before revealing status or applying a policy update.
    // Neither a replayed grant nor clock rollback can reopen a terminal copy.
    fn check(&mut self, access: Access) -> Result<(), Error> {
        if access.active != self.grant.owner {
            return Err(Error::WrongOwner);
        }
        if matches!(self.state, State::Revoked) || matches!(access.policy, Policy::Revoked) {
            self.state = State::Revoked;
            return Err(Error::Revoked);
        }
        if matches!(self.state, State::Expired) || access.now >= self.grant.expires_at {
            self.state = State::Expired;
            return Err(Error::Expired);
        }
        if access.grant()? != self.grant {
            return Err(Error::Denied);
        }
        self.base.verify()?;
        if let Some(local) = &self.local {
            local.verify()?;
        }
        Ok(())
    }

    pub fn preview(&mut self, access: Access) -> Result<Preview<'_>, Error> {
        self.check(access)?;
        Ok(Preview {
            grant: self.grant,
            base: &self.base,
            local: self.local.as_ref(),
        })
    }

    fn ready(&self) -> Result<(), Error> {
        match self.state {
            State::Ready => Ok(()),
            State::Staged(_) => Err(Error::PendingWrite),
            State::Conflict(receipt) => Err(Error::Conflict(receipt)),
            State::Revoked => Err(Error::Revoked),
            State::Expired => Err(Error::Expired),
        }
    }

    /// Reserve the whole temporary write while retaining both committed slots.
    pub fn stage(&mut self, access: Access, bytes: &[u8], free_bytes: usize) -> Result<(), Error> {
        self.check(access)?;
        self.ready()?;
        if bytes.len() > free_bytes {
            return Err(Error::DiskFull);
        }
        self.state = State::Staged(Snapshot {
            bytes: bytes.to_vec(),
            sha256: Snapshot::digest(bytes),
        });
        Ok(())
    }

    /// Model atomic publication. A failed verification leaves the old edit visible.
    pub fn commit(&mut self, access: Access) -> Result<(), Error> {
        self.check(access)?;
        let State::Staged(temp) = &self.state else {
            return Err(Error::NoPendingWrite);
        };
        temp.verify()?;
        if let State::Staged(temp) = std::mem::replace(&mut self.state, State::Ready) {
            self.local = Some(temp);
        }
        Ok(())
    }

    /// On restart discard only an uncommitted write, even if it looks complete.
    pub fn recover(&mut self, access: Access) -> Result<(), Error> {
        self.check(access)?;
        if matches!(self.state, State::Staged(_)) {
            self.state = State::Ready;
        }
        Ok(())
    }

    /// Require a fresh server projection. Never rebase or acknowledge an upload here.
    pub fn reconnect(&mut self, access: Access, head: &Launch) -> Result<Upload<'_>, Error> {
        self.check(access)?;
        self.ready()?;
        let version = self.grant.version(head)?;
        let edit = self.local.as_ref().ok_or(Error::NoChanges)?;
        if edit.sha256 == self.base.sha256 {
            return Err(Error::NoChanges);
        }
        if version != self.grant.version_id {
            let receipt = Conflict {
                base_version: self.grant.version_id,
                server_version: version,
                base_sha256: self.base.sha256,
                local_sha256: edit.sha256,
            };
            self.state = State::Conflict(receipt);
            return Err(Error::Conflict(receipt));
        }
        Snapshot::check_projection(head, self.base.bytes.len(), self.base.sha256)?;
        Ok(Upload {
            expected_base: self.grant.version_id,
            edit,
        })
    }
}

#[cfg(test)]
mod offline_tests;
