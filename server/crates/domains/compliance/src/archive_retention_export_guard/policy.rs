//! U04 offline preflight. Supply a live server grant, complete ordered inventory
//! and capacity from one snapshot. Repeat with fresh evidence at confirmation.
//! The only outputs are server copy candidates and verified export summaries.
//! Nothing here releases a hold, removes a source or writes a local archive.
#![forbid(unsafe_code)]

use super::{
    add_bytes, require_direct_user, ArchiveItem, Error, ExportGuard, ExportScope, Mailbox,
    Manifest, Record,
};
use crate::retention_label_cascade::{resolve, Decision, PolicyTags, RetentionPolicyTag};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{Digest as _, Sha256};

// UTC through 9999-12-31, consistent with the compliance retention guards.
const MAX_UNIX_US: i64 = 253_402_300_799_999_999;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Archive(RetentionPolicyTag),
    Export,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub scope: ExportScope,
    pub operation: Operation,
}

/// Independently resolved for this exact mailbox, window and policy. For
/// members this must include live mail.export authority. Never take from wire.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub actor: ActorId,
    pub generation: Generation,
    pub approved: Request,
}

/// Destination usage and inclusive limit. No credit for removing originals.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Capacity {
    pub mailbox: Mailbox,
    pub used_bytes: u64,
    pub limit_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Impact {
    pub selected: usize,
    /// Held messages stay in place. An authorized export can include copies.
    pub held: usize,
    pub not_due: usize,
    pub selected_bytes: u64,
    pub projected_bytes: u64,
    pub capacity: Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Evidence(Error),
    InvalidPolicy,
    StalePreview,
    NoSelection,
    InsufficientCapacity,
}

impl From<Error> for Denial {
    fn from(error: Error) -> Self {
        Self::Evidence(error)
    }
}

pub struct Session {
    tenant: Option<i64>,
    actor: ActorId,
    generation: Generation,
    can_archive: bool,
}

impl Session {
    /// A direct member may present an export grant. Archive planning also
    /// needs a matching administrator with global compliance.write.
    pub fn new(user: &UserPrincipal, admin: Option<&AdminPrincipal>) -> Result<Self, Error> {
        let identity = (user.user(), user.generation());
        require_direct_user(
            identity,
            admin.map_or(identity, |a| (a.actor(), a.generation())),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Ok(Self {
            tenant: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            can_archive: admin
                .is_some_and(|a| a.require_global_permission(&["compliance.write"]).is_ok()),
        })
    }

    /// Preview metadata before any content read. Records are ordered by
    /// (timestamp, item ID) and include the complete half-open selection.
    pub fn preview(
        self,
        grant: Grant,
        request: Request,
        records: &[Record],
        capacity: Capacity,
        now_us: i64,
    ) -> Result<Preview, Denial> {
        if self.actor != grant.actor
            || self.generation == Generation(0)
            || self.generation != grant.generation
            || request != grant.approved
            || request.scope.mailbox != capacity.mailbox
            || request.scope.purge_on_export
            || (!self.can_archive && matches!(request.operation, Operation::Archive(_)))
        {
            return Err(Error::Forbidden.into());
        }
        request.scope.validate(self.tenant, now_us)?;
        if now_us > MAX_UNIX_US {
            return Err(Error::InvalidWindow.into());
        }
        if let Operation::Archive(tag) = request.operation {
            if tag.retention_days.is_none() {
                return Err(Denial::InvalidPolicy);
            }
        }
        request.scope.check_records(records, |row| *row)?;
        if capacity.limit_bytes == 0 {
            return Err(Error::SizeLimit.into());
        }

        let mut entries = Vec::new();
        entries
            .try_reserve_exact(records.len())
            .map_err(|_| Error::AllocationFailed)?;
        let mut impact = Impact {
            selected: 0,
            held: 0,
            not_due: 0,
            selected_bytes: 0,
            projected_bytes: capacity.used_bytes,
            capacity,
        };
        let empty_digest = Digest(Sha256::digest(b"").into());
        for &record in records {
            if record.content.sha256 == Digest([0; 32]) || record.content.sha256 == empty_digest {
                return Err(Error::InvalidItem.into());
            }
            let holds = record.holds.ok_or(Error::IncompleteHolds)?;
            if holds.litigation || holds.in_place || holds.retention_lock {
                impact.held = increment(impact.held)?;
            }
            let selected = match request.operation {
                Operation::Export => true,
                Operation::Archive(tag) => {
                    // Truncate the elapsed duration, never the two endpoints.
                    let age = now_us
                        .checked_sub(record.timestamp_us)
                        .and_then(|us| us.checked_div(1_000_000))
                        .ok_or(Error::InvalidWindow)?;
                    let resolution = resolve(PolicyTags::default(), Some(tag), holds, 0, age)
                        .map_err(|_| Denial::InvalidPolicy)?;
                    match resolution.decision {
                        Decision::MoveToArchive => true,
                        Decision::RetainUnderHold => false,
                        Decision::RetainNotDue => {
                            impact.not_due = increment(impact.not_due)?;
                            false
                        }
                        _ => return Err(Denial::InvalidPolicy),
                    }
                }
            };
            if selected {
                impact.selected = increment(impact.selected)?;
                impact.selected_bytes =
                    add_bytes(impact.selected_bytes, record.content.byte_count)?;
            }
            entries.push((record, selected));
        }
        impact.projected_bytes = capacity
            .used_bytes
            .checked_add(impact.selected_bytes)
            .ok_or(Error::SizeLimit)?;
        Ok(Preview {
            grant,
            now_us,
            impact,
            entries,
        })
    }
}

fn increment(value: usize) -> Result<usize, Error> {
    value.checked_add(1).ok_or(Error::InvalidCount)
}

#[must_use]
pub struct Preview {
    grant: Grant,
    now_us: i64,
    impact: Impact,
    entries: Vec<(Record, bool)>,
}

impl Preview {
    pub fn request(&self) -> Request {
        self.grant.approved
    }

    pub fn impact(&self) -> Impact {
        self.impact
    }

    pub fn selected(&self) -> impl Iterator<Item = &Record> {
        self.entries
            .iter()
            .filter_map(|(row, take)| take.then_some(row))
    }

    fn recheck(&self, live: &Self) -> Result<(), Denial> {
        if live.now_us < self.now_us
            || self.grant != live.grant
            || self.impact != live.impact
            || self.entries != live.entries
        {
            return Err(Denial::StalePreview);
        }
        if self.impact.selected == 0 {
            return Err(Denial::NoSelection);
        }
        if self.impact.projected_bytes > self.impact.capacity.limit_bytes {
            return Err(Denial::InsufficientCapacity);
        }
        Ok(())
    }

    /// Recheck atomically with any future server copy. Retain original
    /// retention starts and all source content, including attachments.
    pub fn confirm_archive(self, live: Self) -> Result<impl Iterator<Item = Record>, Denial> {
        if !matches!(self.request().operation, Operation::Archive(_)) {
            return Err(Error::Forbidden.into());
        }
        self.recheck(&live)?;
        Ok(self
            .entries
            .into_iter()
            .filter_map(|(row, take)| take.then_some(row)))
    }

    /// The independent audit verifier and detached pin cannot substitute for
    /// the member grant. Even a valid manifest must match every previewed row.
    pub fn verify_export(
        self,
        live: Self,
        verifier: ExportGuard,
        items: &[ArchiveItem<'_>],
        manifest: &Manifest,
        pin: Digest,
    ) -> Result<Impact, Denial> {
        if self.request().operation != Operation::Export {
            return Err(Error::Forbidden.into());
        }
        self.recheck(&live)?;
        if manifest.scope != self.request().scope
            || items.len() != self.entries.len()
            || self
                .selected()
                .zip(items)
                .any(|(row, item)| *row != item.record())
        {
            return Err(Error::IntegrityMismatch.into());
        }
        verifier.verify(items, manifest, pin)?;
        Ok(self.impact)
    }
}

#[cfg(test)]
mod tests;
