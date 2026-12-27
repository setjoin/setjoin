//! F03 Stage A. Plan a keep-both resolution for a mirror without branches
//! (ARCH-046). The rename keeps the original node and bytes. The edited bytes
//! get a new sibling, even when the edit arrived first.
//!
//! Bind each operation to its authenticated device before calling. Pin both
//! contents and recheck the snapshot, grants and destination uniqueness at
//! apply time. Publish the rename, exclusive copy and lineage together or
//! leave both changes pending. This model performs no writes.
#![forbid(unsafe_code)]

const MAX_NAME_BYTES: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub tenant_id: i64,
    pub space_id: i64,
    pub parent_id: i64,
    pub node_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub node: Node,
    pub name: String,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Device {
    pub device_id: i64,
    pub device_epoch: u64,
    pub grant_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change<'a> {
    Rename(&'a str),
    /// SHA-256 of the pinned edited content.
    Modify([u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operation<'a> {
    /// The only allowed location, before and after the change.
    pub node: Node,
    pub base_revision: u64,
    pub device: Device,
    pub change: Change<'a>,
}

/// Trusted observations for the authenticated file and its live parent.
/// Supply both active device grants and a stable, unused node reservation
/// for this conflict. Reserving an ID must not create an empty file.
pub struct Snapshot<'a> {
    pub base: Version,
    pub revision: u64,
    pub active_devices: [Device; 2],
    pub copy_node: Node,
    /// All other children of this parent as (node ID, name) pairs.
    pub siblings: &'a [(i64, &'a str)],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    pub source: Node,
    pub base_revision: u64,
    pub original_name: String,
    pub renamed_by: Device,
    pub modified_by: Device,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Preservation {
    pub canonical: Version,
    pub conflict_copy: Version,
    pub lineage: Lineage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictError {
    InvalidIdentity,
    WrongScope,
    StaleEpoch,
    WrongRevision,
    NotConcurrent,
    InvalidName,
    DestinationOccupied,
}

impl Snapshot<'_> {
    /// Resolve exactly one rename and one distinct content edit. Neither
    /// arrival order nor the order of the trusted device records breaks ties.
    pub fn resolve(
        &self,
        first: Operation<'_>,
        second: Operation<'_>,
    ) -> Result<Preservation, ConflictError> {
        self.check_pair(first, second)?;
        let (name, edited, renamed_by, modified_by) = match (first.change, second.change) {
            (Change::Rename(name), Change::Modify(digest)) => {
                (name, digest, first.device, second.device)
            }
            (Change::Modify(digest), Change::Rename(name)) => {
                (name, digest, second.device, first.device)
            }
            _ => return Err(ConflictError::NotConcurrent),
        };
        validate_segment(&self.base.name)?;
        validate_segment(name)?;
        if name == self.base.name || edited == self.base.sha256 {
            return Err(ConflictError::NotConcurrent);
        }

        let copy_name = conflict_name(&self.base.name, self.copy_node.node_id);
        validate_segment(&copy_name)?;
        self.check_destinations(name, &copy_name)?;

        Ok(Preservation {
            canonical: Version {
                node: self.base.node,
                name: name.to_owned(),
                sha256: self.base.sha256,
            },
            conflict_copy: Version {
                node: self.copy_node,
                name: copy_name,
                sha256: edited,
            },
            lineage: Lineage {
                source: self.base.node,
                base_revision: self.revision,
                original_name: self.base.name.clone(),
                renamed_by,
                modified_by,
            },
        })
    }

    fn check_pair(&self, first: Operation<'_>, second: Operation<'_>) -> Result<(), ConflictError> {
        let source = self.base.node;
        let copy_id = self.copy_node.node_id;
        if source.tenant_id <= 0
            || source.space_id <= 0
            || source.parent_id <= 0
            || source.node_id <= 0
            || source.node_id == source.parent_id
            || copy_id <= 0
            || copy_id == source.node_id
            || copy_id == source.parent_id
        {
            return Err(ConflictError::InvalidIdentity);
        }
        let sibling = Node {
            node_id: copy_id,
            ..source
        };
        if self.copy_node != sibling || first.node != source || second.node != source {
            return Err(ConflictError::WrongScope);
        }
        if self.revision == 0
            || first.base_revision != self.revision
            || second.base_revision != self.revision
        {
            return Err(ConflictError::WrongRevision);
        }
        for device in [first.device, second.device] {
            if device.device_id <= 0 {
                return Err(ConflictError::InvalidIdentity);
            }
            if device.device_epoch == 0
                || device.grant_epoch == 0
                || !self.active_devices.contains(&device)
            {
                return Err(ConflictError::StaleEpoch);
            }
        }
        if first.device.device_id == second.device.device_id {
            return Err(ConflictError::NotConcurrent);
        }

        Ok(())
    }

    fn check_destinations(&self, name: &str, copy_name: &str) -> Result<(), ConflictError> {
        let canonical_key = name.to_lowercase();
        let copy_key = copy_name.to_lowercase();
        if canonical_key == copy_key || copy_key == self.base.name.to_lowercase() {
            return Err(ConflictError::DestinationOccupied);
        }
        for &(id, sibling) in self.siblings {
            let key = sibling.to_lowercase();
            if id == self.copy_node.node_id
                || id == self.base.node.node_id
                || key == canonical_key
                || key == copy_key
            {
                return Err(ConflictError::DestinationOccupied);
            }
        }
        Ok(())
    }
}

// Use one portable component. Never strip a path prefix or silently repair
// a device alias. The destination still owns filesystem-specific equivalence.
fn validate_segment(name: &str) -> Result<(), ConflictError> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name.trim() != name
        || name.ends_with('.')
        || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || name.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{2044}' | '\u{2215}' | '\u{ff0f}' | '\u{ff3c}')
        })
        || name.as_bytes().windows(3).any(
            |part| matches!(part, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()),
        )
    {
        return Err(ConflictError::InvalidName);
    }
    let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
    let device = stem.trim_end().to_ascii_uppercase();
    if matches!(
        device.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || matches!(
        device
            .strip_prefix("COM")
            .or_else(|| device.strip_prefix("LPT")),
        Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    ) {
        return Err(ConflictError::InvalidName);
    }
    Ok(())
}

fn conflict_name(original: &str, copy_id: i64) -> String {
    let (stem, extension) = match original.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.len() <= 16 => (stem, format!(".{ext}")),
        _ => (original, String::new()),
    };
    let suffix = format!(" (Conflict copy {copy_id}){extension}");
    let mut name = String::new();
    for c in stem.chars() {
        if name.len() + c.len_utf8() + suffix.len() > MAX_NAME_BYTES {
            break;
        }
        name.push(c);
    }
    name.push_str(&suffix);
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConflictError::*;

    const SOURCE: Node = Node {
        tenant_id: 1,
        space_id: 2,
        parent_id: 3,
        node_id: 4,
    };
    const COPY: Node = Node {
        node_id: 5,
        ..SOURCE
    };
    const RENAME: Operation<'static> = Operation {
        node: SOURCE,
        base_revision: 17,
        device: Device {
            device_id: 8,
            device_epoch: 3,
            grant_epoch: 9,
        },
        change: Change::Rename("Final.txt"),
    };
    const EDIT: Operation<'static> = Operation {
        device: Device {
            device_id: 6,
            device_epoch: 4,
            grant_epoch: 7,
        },
        change: Change::Modify([2; 32]),
        ..RENAME
    };

    fn snapshot<'a>() -> Snapshot<'a> {
        Snapshot {
            base: Version {
                node: SOURCE,
                name: "Draft.txt".into(),
                sha256: [1; 32],
            },
            revision: 17,
            active_devices: [RENAME.device, EDIT.device],
            copy_node: COPY,
            siblings: &[(10, "Other.txt")],
        }
    }

    #[test]
    fn both_orders_and_retries_preserve_two_versions_and_their_origin() {
        let mut state = snapshot();
        let expected = Ok(Preservation {
            canonical: Version {
                node: SOURCE,
                name: "Final.txt".into(),
                sha256: [1; 32],
            },
            conflict_copy: Version {
                node: COPY,
                name: "Draft (Conflict copy 5).txt".into(),
                sha256: [2; 32],
            },
            lineage: Lineage {
                source: SOURCE,
                base_revision: 17,
                original_name: "Draft.txt".into(),
                renamed_by: RENAME.device,
                modified_by: EDIT.device,
            },
        });
        assert_eq!(state.resolve(RENAME, EDIT), expected);
        assert_eq!(state.resolve(EDIT, RENAME), expected);
        state.active_devices.reverse();
        assert_eq!(state.resolve(RENAME, EDIT), expected);
    }

    #[test]
    fn both_operations_and_copy_must_stay_in_the_authenticated_parent() {
        let state = snapshot();
        for node in [
            Node {
                tenant_id: 99,
                ..SOURCE
            },
            Node {
                space_id: 99,
                ..SOURCE
            },
            Node {
                parent_id: 99,
                ..SOURCE
            },
        ] {
            assert_eq!(
                state.resolve(Operation { node, ..RENAME }, EDIT),
                Err(WrongScope)
            );
            assert_eq!(
                state.resolve(RENAME, Operation { node, ..EDIT }),
                Err(WrongScope)
            );
            let mut moved = snapshot();
            moved.copy_node = Node {
                node_id: COPY.node_id,
                ..node
            };
            assert_eq!(moved.resolve(RENAME, EDIT), Err(WrongScope));
        }
        let replacement = Operation { node: COPY, ..EDIT };
        assert_eq!(state.resolve(RENAME, replacement), Err(WrongScope));
        assert_eq!(
            state.resolve(
                Operation {
                    node: COPY,
                    ..RENAME
                },
                replacement
            ),
            Err(WrongScope)
        );
    }

    #[test]
    fn no_missing_self_parented_or_reused_node() {
        for id in [-1, 0, SOURCE.node_id, SOURCE.parent_id] {
            let mut state = snapshot();
            state.copy_node.node_id = id;
            assert_eq!(state.resolve(RENAME, EDIT), Err(InvalidIdentity));
        }
        for node in [
            Node {
                parent_id: 0,
                ..SOURCE
            },
            Node {
                parent_id: SOURCE.node_id,
                ..SOURCE
            },
            Node {
                tenant_id: 0,
                ..SOURCE
            },
            Node {
                space_id: -1,
                ..SOURCE
            },
            Node {
                node_id: 0,
                ..SOURCE
            },
        ] {
            let mut state = snapshot();
            state.base.node = node;
            assert_eq!(state.resolve(RENAME, EDIT), Err(InvalidIdentity));
        }
    }

    #[test]
    fn each_device_must_match_its_own_live_epochs() {
        let state = snapshot();
        for (op, other) in [(RENAME, EDIT), (EDIT, RENAME)] {
            for epoch in [0, 1, u64::MAX] {
                for device in [
                    Device {
                        device_epoch: epoch,
                        ..op.device
                    },
                    Device {
                        grant_epoch: epoch,
                        ..op.device
                    },
                ] {
                    let changed = Operation { device, ..op };
                    assert_eq!(state.resolve(changed, other), Err(StaleEpoch));
                    assert_eq!(state.resolve(other, changed), Err(StaleEpoch));
                }
            }
        }
        let mut advanced = snapshot();
        advanced.active_devices[1].grant_epoch += 1;
        assert_eq!(advanced.resolve(RENAME, EDIT), Err(StaleEpoch));
    }

    #[test]
    fn equal_but_stale_revisions_and_divergent_bases_are_rejected() {
        let state = snapshot();
        for base_revision in [0, 16, 18] {
            let rename = Operation {
                base_revision,
                ..RENAME
            };
            let edit = Operation {
                base_revision,
                ..EDIT
            };
            assert_eq!(state.resolve(rename, EDIT), Err(WrongRevision));
            assert_eq!(state.resolve(RENAME, edit), Err(WrongRevision));
            assert_eq!(state.resolve(rename, edit), Err(WrongRevision));
        }
    }

    #[test]
    fn only_distinct_clients_with_one_real_change_of_each_kind_qualify() {
        let state = snapshot();
        for (first, second) in [
            (
                RENAME,
                Operation {
                    device: RENAME.device,
                    ..EDIT
                },
            ),
            (
                RENAME,
                Operation {
                    change: Change::Rename("Other.txt"),
                    ..EDIT
                },
            ),
            (
                Operation {
                    change: Change::Modify([3; 32]),
                    ..RENAME
                },
                EDIT,
            ),
            (
                Operation {
                    change: Change::Rename("Draft.txt"),
                    ..RENAME
                },
                EDIT,
            ),
            (
                RENAME,
                Operation {
                    change: Change::Modify([1; 32]),
                    ..EDIT
                },
            ),
        ] {
            assert_eq!(state.resolve(first, second), Err(NotConcurrent));
        }
    }

    #[test]
    fn unsafe_source_and_destination_names_are_rejected_without_repair() {
        for name in [
            "",
            " ",
            ".",
            "..",
            "a/b",
            r"..\b",
            "C:thing",
            "a%2Fb",
            "a\0b",
            "a\nb",
            "x\u{202e}txt",
            "a\u{ff0f}b",
            "file?",
            "name.",
            " leading",
            "trailing ",
            "CoN.txt",
            "conout$.txt",
            "aux .txt",
            "COM1",
            "lpt².log",
            &"x".repeat(256),
            &"文".repeat(86),
        ] {
            let mut state = snapshot();
            let rename = Operation {
                change: Change::Rename(name),
                ..RENAME
            };
            assert_eq!(state.resolve(rename, EDIT), Err(InvalidName), "{name:?}");
            state.base.name = name.into();
            assert_eq!(state.resolve(RENAME, EDIT), Err(InvalidName), "{name:?}");
        }
    }

    #[test]
    fn copy_suffix_and_extension_survive_utf8_truncation() -> Result<(), ConflictError> {
        let mut state = snapshot();
        state.base.name = format!("{}.docx", "文".repeat(83));
        state.copy_node.node_id = i64::MAX;
        let rename = Operation {
            change: Change::Rename("报告 100% 📄.docx"),
            ..RENAME
        };
        let plan = state.resolve(rename, EDIT)?;
        assert_eq!(plan.canonical.name, "报告 100% 📄.docx");
        let name = plan.conflict_copy.name;
        assert!((253..=255).contains(&name.len()));
        assert!(name.starts_with('文'));
        assert!(name.ends_with(" (Conflict copy 9223372036854775807).docx"));
        Ok(())
    }

    #[test]
    fn a_collision_blocks_the_entire_plan_including_case_aliases() {
        for sibling in [
            (10, "FINAL.txt"),
            (10, "draft (conflict copy 5).TXT"),
            (COPY.node_id, "Unrelated.txt"),
        ] {
            let siblings = [sibling];
            let state = Snapshot {
                siblings: &siblings,
                ..snapshot()
            };
            assert_eq!(state.resolve(RENAME, EDIT), Err(DestinationOccupied));
        }
        let rename = Operation {
            change: Change::Rename("Draft (Conflict copy 5).txt"),
            ..RENAME
        };
        assert_eq!(snapshot().resolve(rename, EDIT), Err(DestinationOccupied));
    }
}
