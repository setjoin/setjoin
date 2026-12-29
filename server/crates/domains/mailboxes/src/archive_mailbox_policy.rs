//! In-Place Archive planning for one authorized primary mailbox. Supply the
//! principal's primary and live directory, quota and hold snapshots independently
//! of request data. Reducers recheck these decisions under lock and own writes.
//! A copy or expansion plan conveys no authority to remove the source.
#![forbid(unsafe_code)]

use crate::mailbox_quota::{Disposition, MailboxQuotas, Store};
use crate::recoverable_items::Hold;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mailbox {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

/// Advance the generation whenever the archive is replaced or access changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub primary: Mailbox,
    pub archive: Mailbox,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Authorized for creation with a reserved archive ID.
    Unprovisioned,
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoExpand {
    /// Trigger when remaining capacity falls to this many bytes or less.
    pub headroom_bytes: u64,
    pub chunk_bytes: u64,
    pub max_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveMailbox {
    pub binding: Binding,
    pub state: State,
    /// Logical store limits apply independently of physical chunk allocation.
    pub quotas: MailboxQuotas,
    pub primary_used_bytes: u64,
    pub archive_used_bytes: u64,
    /// Initial allocation for creation, confirmed allocation for an active archive.
    pub capacity_bytes: u64,
    /// None for fixed-capacity archives, including local Exchange Server archives.
    pub auto_expand: Option<AutoExpand>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    Disabled,
    Revoked,
    Unprovisioned,
    InvalidCapacity,
    Overflow,
    ArchiveFull,
    IneligibleFolder,
    UnknownHold,
    InvalidOperation,
    UnconfirmedCopy,
    StaleCopy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provision {
    Create {
        binding: Binding,
        capacity_bytes: u64,
    },
    AlreadyProvisioned,
}

/// Apply only against the same binding and confirmed capacity. Retrying a
/// request targets the same absolute size and cannot allocate a second chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expansion {
    pub binding: Binding,
    pub from_bytes: u64,
    pub to_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderKind {
    User,
    System,
    Search,
    RecoverableItems,
}

/// The revision must cover all contents of the folder being copied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Folder {
    pub mailbox: Mailbox,
    pub id: i64,
    pub revision: u64,
    pub kind: FolderKind,
    pub bytes: u64,
}

/// Copy the complete revision with its effective hold. The operation ID is
/// server assigned and unique per attempt across both mailboxes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyRequest {
    pub binding: Binding,
    pub folder: Folder,
    pub operation_id: [u8; 16],
    pub hold: Hold,
}

/// A durable receipt from the archive writer for the entire copied revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitAck {
    pub copied: CopyRequest,
    pub archive_folder_id: i64,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct CopyPlan {
    request: CopyRequest,
    pub primary_quota: Disposition,
    pub archive_quota: Disposition,
    pub expansion: Option<Expansion>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum SourceAction {
    Retain,
    Remove,
}

impl Binding {
    pub(crate) fn belongs_to(self, primary: Mailbox) -> bool {
        self.primary == primary
            && primary.tenant_id > 0
            && primary.mailbox_id > 0
            && self.archive.tenant_id == primary.tenant_id
            && self.archive.mailbox_id > 0
            && self.archive != primary
            && self.generation != 0
    }
}

impl ArchiveMailbox {
    fn check(&self, primary: Mailbox) -> Result<(), Error> {
        if !self.binding.belongs_to(primary) {
            return Err(Error::InvalidScope);
        }
        match self.state {
            State::Disabled => return Err(Error::Disabled),
            State::Revoked => return Err(Error::Revoked),
            State::Unprovisioned | State::Active => {}
        }
        if self.capacity_bytes == 0
            || self.archive_used_bytes > self.capacity_bytes
            || (self.state == State::Unprovisioned && self.archive_used_bytes != 0)
            || self.auto_expand.is_some_and(|policy| {
                policy.headroom_bytes == 0
                    || policy.headroom_bytes >= self.capacity_bytes
                    || policy.chunk_bytes == 0
                    || policy.max_bytes < self.capacity_bytes
            })
        {
            return Err(Error::InvalidCapacity);
        }
        Ok(())
    }

    pub(crate) fn require_active(&self, primary: Mailbox) -> Result<(), Error> {
        self.check(primary)?;
        if self.state != State::Active {
            return Err(Error::Unprovisioned);
        }
        Ok(())
    }

    pub fn plan_provision(&self, primary: Mailbox) -> Result<Provision, Error> {
        self.check(primary)?;
        if self.state == State::Active {
            return Ok(Provision::AlreadyProvisioned);
        }
        self.project_archive(0)?;
        Ok(Provision::Create {
            binding: self.binding,
            capacity_bytes: self.capacity_bytes,
        })
    }

    fn project_archive(&self, incoming_bytes: u64) -> Result<(u64, Disposition), Error> {
        let projected = self
            .archive_used_bytes
            .checked_add(incoming_bytes)
            .ok_or(Error::Overflow)?;
        let quota = self
            .quotas
            .evaluate(Store::InPlaceArchive, projected, 0)
            .map_err(|_| Error::Overflow)?;
        if quota == Disposition::DenyAll {
            return Err(Error::ArchiveFull);
        }
        Ok((projected, quota))
    }

    /// Pass zero for a background check. A projected write can trigger one
    /// full chunk, but only confirmed capacity counts toward move eligibility.
    pub fn plan_expansion(
        &self,
        primary: Mailbox,
        incoming_bytes: u64,
    ) -> Result<Option<Expansion>, Error> {
        self.require_active(primary)?;
        let (projected, _) = self.project_archive(incoming_bytes)?;
        self.expansion_for(projected)
    }

    fn expansion_for(&self, projected: u64) -> Result<Option<Expansion>, Error> {
        let Some(policy) = self.auto_expand else {
            return Ok(None);
        };
        if projected > policy.max_bytes {
            return Err(Error::ArchiveFull);
        }
        let threshold = self
            .capacity_bytes
            .checked_sub(policy.headroom_bytes)
            .ok_or(Error::InvalidCapacity)?;
        if projected < threshold || self.capacity_bytes == policy.max_bytes {
            return Ok(None);
        }
        let target = self
            .capacity_bytes
            .checked_add(policy.chunk_bytes)
            .ok_or(Error::Overflow)?;
        if target > policy.max_bytes {
            return Ok(None);
        }
        Ok(Some(Expansion {
            binding: self.binding,
            from_bytes: self.capacity_bytes,
            to_bytes: target,
        }))
    }

    /// Only ordinary user folders can move as a unit. Primary pressure is
    /// informational. An archive copy is an incoming write, never a send.
    pub fn plan_move(
        &self,
        primary: Mailbox,
        folder: Folder,
        hold: Option<Hold>,
        operation_id: [u8; 16],
    ) -> Result<CopyPlan, Error> {
        self.require_active(primary)?;
        if folder.mailbox != primary {
            return Err(Error::InvalidScope);
        }
        if folder.kind != FolderKind::User
            || folder.id <= 0
            || folder.revision == 0
            || folder.bytes > self.primary_used_bytes
        {
            return Err(Error::IneligibleFolder);
        }
        if operation_id == [0; 16] {
            return Err(Error::InvalidOperation);
        }
        let hold = hold.ok_or(Error::UnknownHold)?;
        let (projected, archive_quota) = self.project_archive(folder.bytes)?;
        if projected > self.capacity_bytes {
            return Err(Error::ArchiveFull);
        }
        let primary_quota = self
            .quotas
            .evaluate(Store::Primary, self.primary_used_bytes, 0)
            .map_err(|_| Error::Overflow)?;
        Ok(CopyPlan {
            request: CopyRequest {
                binding: self.binding,
                folder,
                operation_id,
                hold,
            },
            primary_quota,
            archive_quota,
            expansion: self.expansion_for(projected)?,
        })
    }
}

impl CopyPlan {
    pub fn request(&self) -> CopyRequest {
        self.request
    }

    /// Supply the independently read durable receipt for a still-present
    /// archive copy. Failed, pending or unknown commits supply None. Every
    /// error leaves the source intact. Read both logical usage counters,
    /// folder revision and holds in the transaction consuming this decision.
    pub fn source_action(
        &self,
        primary: Mailbox,
        live: &ArchiveMailbox,
        folder: Folder,
        hold: Option<Hold>,
        committed: Option<CommitAck>,
    ) -> Result<SourceAction, Error> {
        live.require_active(primary)?;
        if live.binding != self.request.binding
            || folder != self.request.folder
            || folder.bytes > live.primary_used_bytes
        {
            return Err(Error::StaleCopy);
        }
        if folder.bytes > live.archive_used_bytes
            || !committed.is_some_and(|ack| ack.copied == self.request && ack.archive_folder_id > 0)
        {
            return Err(Error::UnconfirmedCopy);
        }
        let hold = hold.ok_or(Error::UnknownHold)?;
        if self.request.hold != Hold::None || hold != Hold::None {
            return Ok(SourceAction::Retain);
        }
        Ok(SourceAction::Remove)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_quota::{QuotaError, Thresholds};

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 11,
    };
    const ARCHIVE: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 12,
    };
    const FOREIGN: Mailbox = Mailbox {
        tenant_id: 2,
        ..PRIMARY
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: ARCHIVE,
        generation: 3,
    };
    const FOLDER: Folder = Folder {
        mailbox: PRIMARY,
        id: 4,
        revision: 5,
        kind: FolderKind::User,
        bytes: 10,
    };
    const GROWTH: AutoExpand = AutoExpand {
        headroom_bytes: 10,
        chunk_bytes: 50,
        max_bytes: 200,
    };
    const CLEAR: Option<Hold> = Some(Hold::None);
    const OP: [u8; 16] = [6; 16];
    const RECEIPT: CommitAck = CommitAck {
        copied: CopyRequest {
            binding: BINDING,
            folder: FOLDER,
            operation_id: OP,
            hold: Hold::None,
        },
        archive_folder_id: 7,
    };

    fn active() -> ArchiveMailbox {
        ArchiveMailbox {
            binding: BINDING,
            state: State::Active,
            quotas: MailboxQuotas {
                primary: Thresholds::new(30, 40, 50).expect("primary thresholds"),
                in_place_archive: Thresholds::new(90, 150, 200).expect("archive thresholds"),
                recoverable_items: Thresholds::new(0, 0, 0).expect("closed store"),
            },
            primary_used_bytes: 50,
            archive_used_bytes: 80,
            capacity_bytes: 100,
            auto_expand: Some(GROWTH),
        }
    }

    #[test]
    fn provision_is_scoped_and_does_not_activate_the_archive() {
        let mut live = ArchiveMailbox {
            state: State::Unprovisioned,
            archive_used_bytes: 0,
            ..active()
        };
        let create = Provision::Create {
            binding: BINDING,
            capacity_bytes: 100,
        };
        assert_eq!(live.plan_provision(PRIMARY), Ok(create));
        assert_eq!(live.plan_provision(PRIMARY), Ok(create));
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
            Err(Error::Unprovisioned)
        );
        assert_eq!(live.plan_expansion(PRIMARY, 0), Err(Error::Unprovisioned));
        live.archive_used_bytes = 1;
        assert_eq!(live.plan_provision(PRIMARY), Err(Error::InvalidCapacity));
        live.state = State::Active;
        assert_eq!(
            live.plan_provision(PRIMARY),
            Ok(Provision::AlreadyProvisioned)
        );
    }

    #[test]
    fn rejects_cross_tenant_cross_mailbox_and_invalid_bindings() {
        let mut live = active();
        for caller in [FOREIGN, ARCHIVE] {
            assert_eq!(live.plan_provision(caller), Err(Error::InvalidScope));
            assert_eq!(live.plan_expansion(caller, 10), Err(Error::InvalidScope));
            assert_eq!(
                live.plan_move(caller, FOLDER, CLEAR, OP),
                Err(Error::InvalidScope)
            );
            let folder = Folder {
                mailbox: caller,
                ..FOLDER
            };
            assert_eq!(
                live.plan_move(PRIMARY, folder, CLEAR, OP),
                Err(Error::InvalidScope)
            );
        }
        for archive in [
            PRIMARY,
            Mailbox {
                tenant_id: 2,
                ..ARCHIVE
            },
            Mailbox {
                mailbox_id: 0,
                ..ARCHIVE
            },
        ] {
            live.binding.archive = archive;
            assert_eq!(live.plan_provision(PRIMARY), Err(Error::InvalidScope));
        }
        live.binding = Binding {
            generation: 0,
            ..BINDING
        };
        assert_eq!(live.plan_provision(PRIMARY), Err(Error::InvalidScope));
        live.binding.primary.tenant_id = 0;
        live.binding.archive.tenant_id = 0;
        live.binding.generation = 1;
        assert_eq!(
            live.plan_provision(live.binding.primary),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn disabled_and_revoked_block_every_phase_including_cleanup() -> Result<(), Error> {
        let mut live = active();
        let plan = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        for (state, error) in [
            (State::Disabled, Error::Disabled),
            (State::Revoked, Error::Revoked),
        ] {
            live.state = state;
            assert_eq!(live.plan_provision(PRIMARY), Err(error));
            assert_eq!(live.plan_expansion(PRIMARY, 10), Err(error));
            assert_eq!(live.plan_move(PRIMARY, FOLDER, CLEAR, OP), Err(error));
            assert_eq!(
                plan.source_action(PRIMARY, &live, FOLDER, CLEAR, Some(RECEIPT)),
                Err(error)
            );
        }
        Ok(())
    }

    #[test]
    fn expansion_tracks_confirmed_chunks_and_never_spends_a_pending_allocation() {
        let mut live = active();
        let first = Expansion {
            binding: BINDING,
            from_bytes: 100,
            to_bytes: 150,
        };
        assert_eq!(live.plan_expansion(PRIMARY, 9), Ok(None));
        assert_eq!(live.plan_expansion(PRIMARY, 10), Ok(Some(first)));
        live.archive_used_bytes = 91;
        assert_eq!(live.plan_expansion(PRIMARY, 0), Ok(Some(first)));
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
            Err(Error::ArchiveFull)
        );
        live.capacity_bytes = first.to_bytes;
        assert_eq!(live.plan_expansion(PRIMARY, 0), Ok(None));
        assert!(live.plan_move(PRIMARY, FOLDER, CLEAR, OP).is_ok());
        live.archive_used_bytes = 140;
        assert_eq!(
            live.plan_expansion(PRIMARY, 0),
            Ok(Some(Expansion {
                binding: BINDING,
                from_bytes: 150,
                to_bytes: 200,
            }))
        );
        live.auto_expand = Some(AutoExpand {
            max_bytes: 199,
            ..GROWTH
        });
        assert_eq!(live.plan_expansion(PRIMARY, 0), Ok(None));
        live.auto_expand = None;
        assert_eq!(live.plan_expansion(PRIMARY, 0), Ok(None));
        live.archive_used_bytes = 141;
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
            Err(Error::ArchiveFull)
        );
    }

    #[test]
    fn malformed_capacity_and_overflow_fail_closed() -> Result<(), QuotaError> {
        let mut live = active();
        for policy in [
            AutoExpand {
                headroom_bytes: 0,
                ..GROWTH
            },
            AutoExpand {
                headroom_bytes: 100,
                ..GROWTH
            },
            AutoExpand {
                chunk_bytes: 0,
                ..GROWTH
            },
            AutoExpand {
                max_bytes: 99,
                ..GROWTH
            },
        ] {
            live.auto_expand = Some(policy);
            assert_eq!(live.plan_expansion(PRIMARY, 0), Err(Error::InvalidCapacity));
            assert_eq!(
                live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
                Err(Error::InvalidCapacity)
            );
        }
        live.auto_expand = Some(AutoExpand {
            max_bytes: u64::MAX,
            ..GROWTH
        });
        live.quotas.in_place_archive = Thresholds::new(1, 2, u64::MAX)?;
        live.capacity_bytes = u64::MAX - 1;
        live.archive_used_bytes = u64::MAX - 2;
        assert_eq!(live.plan_expansion(PRIMARY, 0), Err(Error::Overflow));
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
            Err(Error::Overflow)
        );
        live.capacity_bytes = 100;
        assert_eq!(live.plan_expansion(PRIMARY, 0), Err(Error::InvalidCapacity));
        Ok(())
    }

    #[test]
    fn primary_pressure_neither_blocks_a_copy_nor_subsidizes_archive_quota() -> Result<(), Error> {
        let mut live = active();
        let plan = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        assert_eq!(plan.primary_quota, Disposition::DenyAll);
        assert_eq!(plan.archive_quota, Disposition::Warn);
        assert_eq!(plan.expansion, live.plan_expansion(PRIMARY, 10)?);
        assert_eq!(plan.request(), RECEIPT.copied);
        assert_eq!((live.primary_used_bytes, live.archive_used_bytes), (50, 80));
        live.primary_used_bytes = 10;
        live.capacity_bytes = 200;
        live.archive_used_bytes = 189;
        let plan = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        assert_eq!(plan.primary_quota, Disposition::Allow);
        assert_eq!(plan.archive_quota, Disposition::DenySend);
        assert_eq!(plan.expansion, None);
        live.archive_used_bytes = 190;
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, OP),
            Err(Error::ArchiveFull)
        );
        Ok(())
    }

    #[test]
    fn rejects_protected_folders_and_missing_evidence() {
        let live = active();
        for folder in [
            Folder {
                kind: FolderKind::System,
                ..FOLDER
            },
            Folder {
                kind: FolderKind::Search,
                ..FOLDER
            },
            Folder {
                kind: FolderKind::RecoverableItems,
                ..FOLDER
            },
            Folder { id: -1, ..FOLDER },
            Folder {
                revision: 0,
                ..FOLDER
            },
            Folder {
                bytes: 51,
                ..FOLDER
            },
        ] {
            assert_eq!(
                live.plan_move(PRIMARY, folder, CLEAR, OP),
                Err(Error::IneligibleFolder)
            );
        }
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, None, OP),
            Err(Error::UnknownHold)
        );
        assert_eq!(
            live.plan_move(PRIMARY, FOLDER, CLEAR, [0; 16]),
            Err(Error::InvalidOperation)
        );
    }

    #[test]
    fn only_a_matching_commit_and_unchanged_source_permit_removal() -> Result<(), Error> {
        let mut live = active();
        let plan = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        let copied = RECEIPT.copied;
        let check = |ack| plan.source_action(PRIMARY, &live, FOLDER, CLEAR, ack);
        assert_eq!(check(None), Err(Error::UnconfirmedCopy));
        assert_eq!(
            check(Some(CommitAck {
                archive_folder_id: 0,
                ..RECEIPT
            })),
            Err(Error::UnconfirmedCopy)
        );
        for wrong in [
            CopyRequest {
                operation_id: [1; 16],
                ..copied
            },
            CopyRequest {
                binding: Binding {
                    primary: FOREIGN,
                    ..BINDING
                },
                ..copied
            },
            CopyRequest {
                binding: Binding {
                    generation: 4,
                    ..BINDING
                },
                ..copied
            },
            CopyRequest {
                folder: Folder { id: 8, ..FOLDER },
                ..copied
            },
            CopyRequest {
                folder: Folder { bytes: 9, ..FOLDER },
                ..copied
            },
            CopyRequest {
                hold: Hold::Discovery,
                ..copied
            },
        ] {
            assert_eq!(
                check(Some(CommitAck {
                    copied: wrong,
                    ..RECEIPT
                })),
                Err(Error::UnconfirmedCopy)
            );
        }
        assert_eq!(check(Some(RECEIPT)), Ok(SourceAction::Remove));
        let changed = Folder {
            revision: 6,
            ..FOLDER
        };
        assert_eq!(
            plan.source_action(PRIMARY, &live, changed, CLEAR, Some(RECEIPT)),
            Err(Error::StaleCopy)
        );
        assert_eq!(
            plan.source_action(FOREIGN, &live, FOLDER, CLEAR, Some(RECEIPT)),
            Err(Error::InvalidScope)
        );
        live.binding.generation = 4;
        assert_eq!(
            plan.source_action(PRIMARY, &live, FOLDER, CLEAR, Some(RECEIPT)),
            Err(Error::StaleCopy)
        );
        Ok(())
    }

    #[test]
    fn a_receipt_cannot_override_inconsistent_live_usage() -> Result<(), Error> {
        let mut live = active();
        live.archive_used_bytes = 0;
        let plan = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        let check = |snapshot: &ArchiveMailbox| {
            plan.source_action(PRIMARY, snapshot, FOLDER, CLEAR, Some(RECEIPT))
        };
        assert_eq!(check(&live), Err(Error::UnconfirmedCopy));
        live.archive_used_bytes = FOLDER.bytes;
        assert_eq!(check(&live), Ok(SourceAction::Remove));
        live.primary_used_bytes = 0;
        assert_eq!(check(&live), Err(Error::StaleCopy));
        Ok(())
    }

    #[test]
    fn preserves_original_and_new_holds_even_after_commit() -> Result<(), Error> {
        let live = active();
        let clear = live.plan_move(PRIMARY, FOLDER, CLEAR, OP)?;
        assert_eq!(
            clear.source_action(PRIMARY, &live, FOLDER, None, Some(RECEIPT)),
            Err(Error::UnknownHold)
        );
        for hold in [Hold::Discovery, Hold::Litigation] {
            let held = live.plan_move(PRIMARY, FOLDER, Some(hold), OP)?;
            assert_eq!(held.request().hold, hold);
            let ack = CommitAck {
                copied: held.request(),
                ..RECEIPT
            };
            assert_eq!(
                held.source_action(PRIMARY, &live, FOLDER, CLEAR, Some(RECEIPT)),
                Err(Error::UnconfirmedCopy)
            );
            for current in [CLEAR, Some(hold)] {
                assert_eq!(
                    held.source_action(PRIMARY, &live, FOLDER, current, Some(ack)),
                    Ok(SourceAction::Retain)
                );
            }
            assert_eq!(
                clear.source_action(PRIMARY, &live, FOLDER, Some(hold), Some(RECEIPT)),
                Ok(SourceAction::Retain)
            );
        }
        Ok(())
    }
}
