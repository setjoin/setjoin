//! In-memory plans for divergent edits on a Drive mirror. The caller supplies
//! trusted grant, device and checkout state and rechecks it before applying a
//! plan. Copies are for non-branch mirrors or explicit keep-both resolution
//! (ARCH-046). Drive retains authority over version saves and branches.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictError {
    InvalidId,
    UnknownDevice,
    StaleEpoch,
    EpochMismatch,
}

/// A trusted observation. Only an explicitly newer active epoch can restore
/// access after revocation, even when the revocation arrived out of order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Active(u64),
    Revoked(u64),
}

impl Access {
    fn observe(&mut self, next: Self) -> Result<(), ConflictError> {
        let (Self::Active(current) | Self::Revoked(current)) = *self;
        *self = match next {
            Self::Revoked(epoch) => Self::Revoked(current.max(epoch)),
            Self::Active(epoch) if epoch > current || next == *self => next,
            Self::Active(_) => return Err(ConflictError::StaleEpoch),
        };
        Ok(())
    }
}

/// A pending local edit and the current remote head of the same file.
/// The epochs are those captured with the edit. They cannot advance access.
#[derive(Debug, Clone, Copy)]
pub struct SyncConflict<'a> {
    pub device_id: i64,
    pub device_epoch: u64,
    pub grant_epoch: u64,
    pub file_id: i64,
    /// Stable and unique within the device epoch, including across retries.
    pub local_change_id: i64,
    pub remote_version_id: i64,
    /// A verified common ancestor, if still available.
    pub base_version_id: Option<i64>,
    /// The content format supports a three-way merge.
    pub mergeable: bool,
    pub filename: &'a str,
    pub actor_id: i64,
    /// Live hard checkout on this exact file and ref, if any.
    pub hard_lock_holder_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Create exclusively in the scoped parent. Never overwrite a name collision.
    RenameConflictCopy {
        filename: String,
    },
    ThreeWayMerge {
        base_version_id: i64,
        local_change_id: i64,
        remote_version_id: i64,
    },
    LockHeldDefer {
        holder_id: i64,
    },
    /// Wipe the already-bound local scope. No edit metadata is trusted here.
    RevokedWipe,
}

/// Keep one policy per authenticated grant. All devices share the grant
/// fence, but advancing one device cannot invalidate another device's edits.
pub struct SyncConflictPolicy {
    grant: Access,
    devices: BTreeMap<i64, Access>,
}

impl SyncConflictPolicy {
    pub fn new(grant: Access) -> Self {
        Self {
            grant,
            devices: BTreeMap::new(),
        }
    }

    pub fn observe_grant(&mut self, access: Access) -> Result<(), ConflictError> {
        self.grant.observe(access)
    }

    pub fn observe_device(&mut self, device_id: i64, access: Access) -> Result<(), ConflictError> {
        if device_id <= 0 {
            return Err(ConflictError::InvalidId);
        }
        match self.devices.entry(device_id) {
            Entry::Occupied(mut device) => device.get_mut().observe(access),
            Entry::Vacant(device) => {
                device.insert(access);
                Ok(())
            }
        }
    }

    /// Resolve an already identified conflict. Bind the device and actor to
    /// the authenticated scope before calling. A revoked scope always wins.
    /// Otherwise both epochs must match exactly, including on lock retries.
    pub fn resolve(&self, edit: &SyncConflict<'_>) -> Result<Resolution, ConflictError> {
        // Revocation dominates even a stale or malformed pending edit.
        let Access::Active(grant_epoch) = self.grant else {
            return Ok(Resolution::RevokedWipe);
        };
        if edit.device_id <= 0 {
            return Err(ConflictError::InvalidId);
        }
        let Access::Active(device_epoch) = *self
            .devices
            .get(&edit.device_id)
            .ok_or(ConflictError::UnknownDevice)?
        else {
            return Ok(Resolution::RevokedWipe);
        };
        if edit.device_epoch != device_epoch || edit.grant_epoch != grant_epoch {
            return Err(ConflictError::EpochMismatch);
        }
        if edit.file_id <= 0
            || edit.actor_id <= 0
            || edit.local_change_id <= 0
            || edit.remote_version_id <= 0
            || edit.base_version_id.is_some_and(|id| id <= 0)
            || edit.hard_lock_holder_id.is_some_and(|id| id <= 0)
        {
            return Err(ConflictError::InvalidId);
        }
        if let Some(holder_id) = edit.hard_lock_holder_id.filter(|&id| id != edit.actor_id) {
            return Ok(Resolution::LockHeldDefer { holder_id });
        }
        if let (true, Some(base_version_id)) = (edit.mergeable, edit.base_version_id) {
            return Ok(Resolution::ThreeWayMerge {
                base_version_id,
                local_change_id: edit.local_change_id,
                remote_version_id: edit.remote_version_id,
            });
        }
        Ok(Resolution::RenameConflictCopy {
            filename: conflict_copy_name(edit),
        })
    }
}

fn conflict_copy_name(edit: &SyncConflict<'_>) -> String {
    // Discard path prefixes on every platform. Only a short extension may
    // introduce a dot, after the suffix that also disambiguates DOS devices.
    let leaf = edit.filename.rsplit(['/', '\\']).next().unwrap_or_default();
    let (stem, extension) = match leaf.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && !ext.is_empty()
                && ext.len() <= 16
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (stem, format!(".{ext}"))
        }
        _ => (leaf, String::new()),
    };
    let suffix = format!(
        " (Conflict copy {}-{}-{}-{}-{}){extension}",
        edit.file_id,
        edit.device_id,
        edit.device_epoch,
        edit.local_change_id,
        edit.remote_version_id
    );
    let mut safe = String::new();
    for c in stem.chars() {
        let c = if c.is_alphanumeric() || matches!(c, ' ' | '-' | '_') {
            c
        } else {
            '_'
        };
        if safe.len() + c.len_utf8() + suffix.len() > 255 {
            break;
        }
        safe.push(c);
    }
    let stem = safe.trim();
    let stem = if stem.is_empty() { "file" } else { stem };
    format!("{stem}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{Active, Revoked};
    use ConflictError::{EpochMismatch, InvalidId, StaleEpoch, UnknownDevice};
    use Resolution::{LockHeldDefer, RenameConflictCopy, RevokedWipe, ThreeWayMerge};

    fn policy() -> SyncConflictPolicy {
        let mut policy = SyncConflictPolicy::new(Active(4));
        assert_eq!(policy.observe_device(1, Active(7)), Ok(()));
        assert_eq!(policy.observe_device(2, Active(3)), Ok(()));
        policy
    }

    fn edit() -> SyncConflict<'static> {
        SyncConflict {
            device_id: 1,
            device_epoch: 7,
            grant_epoch: 4,
            file_id: 21,
            local_change_id: 5,
            remote_version_id: 12,
            base_version_id: Some(10),
            mergeable: true,
            filename: "notes.txt",
            actor_id: 8,
            hard_lock_holder_id: None,
        }
    }

    #[test]
    fn foreign_checkout_defers_both_strategies_but_holder_can_merge() {
        let policy = policy();
        let mut edit = edit();
        edit.hard_lock_holder_id = Some(edit.actor_id);
        assert_eq!(
            policy.resolve(&edit),
            Ok(ThreeWayMerge {
                base_version_id: 10,
                local_change_id: 5,
                remote_version_id: 12,
            })
        );
        edit.hard_lock_holder_id = Some(9);
        for mergeable in [true, false] {
            edit.mergeable = mergeable;
            assert_eq!(policy.resolve(&edit), Ok(LockHeldDefer { holder_id: 9 }));
        }
    }

    #[test]
    fn missing_base_or_unsupported_format_preserves_a_stable_copy_per_device() {
        let policy = policy();
        let mut edit = edit();
        edit.mergeable = false;
        let copy = Ok(RenameConflictCopy {
            filename: "notes (Conflict copy 21-1-7-5-12).txt".into(),
        });
        assert_eq!(policy.resolve(&edit), copy);
        edit.mergeable = true;
        edit.base_version_id = None;
        assert_eq!(policy.resolve(&edit), copy);
        edit.device_id = 2;
        edit.device_epoch = 3;
        assert_eq!(
            policy.resolve(&edit),
            Ok(RenameConflictCopy {
                filename: "notes (Conflict copy 21-2-3-5-12).txt".into(),
            })
        );
    }

    #[test]
    fn device_fences_are_independent_and_grant_changes_fence_every_device() {
        let mut policy = policy();
        let mut first = edit();
        let mut second = SyncConflict {
            device_id: 2,
            device_epoch: 3,
            ..first
        };
        first.device_epoch = 8;
        assert_eq!(policy.resolve(&first), Err(EpochMismatch));
        assert!(matches!(policy.resolve(&edit()), Ok(ThreeWayMerge { .. })));
        assert_eq!(policy.observe_device(1, Active(8)), Ok(()));
        assert_eq!(policy.observe_device(1, Active(8)), Ok(()));
        assert_eq!(policy.observe_device(1, Active(7)), Err(StaleEpoch));
        assert_eq!(policy.resolve(&edit()), Err(EpochMismatch));
        assert!(matches!(policy.resolve(&first), Ok(ThreeWayMerge { .. })));
        assert!(matches!(policy.resolve(&second), Ok(ThreeWayMerge { .. })));

        second.grant_epoch = 5;
        assert_eq!(policy.resolve(&second), Err(EpochMismatch));
        assert_eq!(policy.observe_grant(Active(u64::MAX)), Ok(()));
        assert_eq!(policy.observe_grant(Active(0)), Err(StaleEpoch));
        assert_eq!(policy.resolve(&first), Err(EpochMismatch));
        assert_eq!(policy.resolve(&second), Err(EpochMismatch));
        second.grant_epoch = u64::MAX;
        assert!(matches!(policy.resolve(&second), Ok(ThreeWayMerge { .. })));
    }

    #[test]
    fn grant_revocation_overrides_merge_copy_and_lock_deferral() {
        let mut policy = policy();
        assert_eq!(policy.observe_grant(Revoked(4)), Ok(()));
        for mergeable in [true, false] {
            for hard_lock_holder_id in [None, Some(8), Some(9)] {
                let pending = SyncConflict {
                    mergeable,
                    hard_lock_holder_id,
                    ..edit()
                };
                assert_eq!(policy.resolve(&pending), Ok(RevokedWipe));
            }
        }
    }

    #[test]
    fn delayed_revocation_wins_and_equal_epoch_cannot_restore_access() {
        let mut policy = policy();
        let mut pending = edit();
        pending.hard_lock_holder_id = Some(9);
        pending.device_epoch = 0;
        pending.file_id = -1;
        assert_eq!(policy.observe_device(1, Revoked(2)), Ok(()));
        assert_eq!(policy.observe_device(1, Active(7)), Err(StaleEpoch));
        assert_eq!(policy.resolve(&pending), Ok(RevokedWipe));
        assert_eq!(policy.resolve(&edit()), Ok(RevokedWipe));
        let second = SyncConflict {
            device_id: 2,
            device_epoch: 3,
            ..edit()
        };
        assert!(matches!(policy.resolve(&second), Ok(ThreeWayMerge { .. })));
        assert_eq!(policy.observe_device(1, Active(8)), Ok(()));
        assert_eq!(policy.resolve(&edit()), Err(EpochMismatch));

        assert_eq!(policy.observe_grant(Revoked(4)), Ok(()));
        assert_eq!(policy.observe_grant(Active(4)), Err(StaleEpoch));
        pending.device_id = 0;
        assert_eq!(policy.resolve(&pending), Ok(RevokedWipe));
        assert_eq!(policy.resolve(&second), Ok(RevokedWipe));
        assert_eq!(policy.observe_grant(Active(5)), Ok(()));
        assert_eq!(policy.resolve(&second), Err(EpochMismatch));
    }

    #[test]
    fn rejects_unknown_devices_and_nonpositive_ids() {
        let mut policy = policy();
        assert_eq!(
            policy.resolve(&SyncConflict {
                device_id: 3,
                ..edit()
            }),
            Err(UnknownDevice)
        );
        for id in [0, -1] {
            assert_eq!(policy.observe_device(id, Active(7)), Err(InvalidId));
            let valid = edit();
            for invalid in [
                SyncConflict {
                    device_id: id,
                    ..valid
                },
                SyncConflict {
                    file_id: id,
                    ..valid
                },
                SyncConflict {
                    actor_id: id,
                    ..valid
                },
                SyncConflict {
                    local_change_id: id,
                    ..valid
                },
                SyncConflict {
                    remote_version_id: id,
                    ..valid
                },
                SyncConflict {
                    base_version_id: Some(id),
                    ..valid
                },
                SyncConflict {
                    hard_lock_holder_id: Some(id),
                    ..valid
                },
            ] {
                assert_eq!(policy.resolve(&invalid), Err(InvalidId));
            }
        }
    }

    #[test]
    fn copy_name_is_one_portable_component() {
        for filename in [
            "",
            ".",
            "..",
            " ../ ",
            r"..\..\CON.txt",
            "/hidden/dir/../NUL.log",
            "a%2f..%5cb",
            "a:b?\0<>\r\n|*",
            "aux.tmp.txt",
            "a\u{202e}txt.exe",
            "a\u{ff0f}b\u{2215}c",
            "trailing. ",
            "a.0123456789abcdefg",
        ] {
            let name = conflict_copy_name(&SyncConflict { filename, ..edit() });
            assert!(!name.starts_with(['.', ' ']));
            assert!(!name.ends_with(['.', ' ']));
            assert!(!name.contains("hidden"));
            assert!(name.matches('.').count() <= 1);
            assert!(name
                .chars()
                .all(|c| c.is_alphanumeric() || " -_().".contains(c)));
            assert!(name
                .split('.')
                .next()
                .is_some_and(|stem| stem.ends_with(" (Conflict copy 21-1-7-5-12)")));
        }
    }

    #[test]
    fn long_unicode_name_keeps_the_suffix_and_extension_with_maximum_ids() {
        let filename = format!("{}.DOCX", "文".repeat(300));
        let pending = SyncConflict {
            filename: &filename,
            file_id: i64::MAX,
            local_change_id: i64::MAX,
            remote_version_id: i64::MAX,
            device_id: i64::MAX,
            device_epoch: u64::MAX,
            ..edit()
        };
        let name = conflict_copy_name(&pending);
        assert!((253..=255).contains(&name.len()));
        assert!(name.starts_with('文'));
        assert!(name.ends_with(").DOCX"));
        assert_eq!(name, conflict_copy_name(&pending));
    }
}
