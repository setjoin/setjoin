//! FolderSync admission for one authenticated enrollment and mailbox. Serialize
//! with the shared device key issuer and supply the full authorized hierarchy,
//! including unchanged branches. The caller owns provisioning, the shared
//! SyncBudget, response encoding and durable storage.
#![forbid(unsafe_code)]

use crate::eas_folder_sync_cap_guard::{valid_id, valid_name, MAX_DISPLAY_NAME_BYTES};
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_folder_sync::{Folder, SyncKey, MAX_DEPTH, MAX_FOLDERS};
use setjoin_http_wire::eas_sync::RemoteWipe;
use std::collections::HashMap;

const ROOT: &str = "0";

/// Effective tenant limits may tighten the wire ceilings. The synthetic
/// root contributes zero to both count and depth.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_folders: usize,
    pub max_depth: usize,
}

/// Fresh, server-resolved evidence. Use None for missing or stale state.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WipeFenced,
    Revoked,
    BindingMismatch,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidSyncKey,
    KeyExhausted,
    TooManyFolders,
    InvalidFolder,
    DuplicateServerId,
    MissingParent,
    Cycle,
    TooDeep,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    current: SyncKey,
    closed: Option<Denial>,
}

impl Guard {
    /// Restore the committed hierarchy key. Zero is for initialization only.
    /// Replay terminal events before serving requests after a restart.
    pub fn new(binding: Binding, current: SyncKey) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            current,
            closed: None,
        })
    }

    fn authorize(&mut self, device: Device) -> Result<(), Denial> {
        // Only matching evidence may close this enrollment or see its status.
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Supply the decoded request key and the trusted last key issued across
    /// all collections. Intervening item syncs can leave gaps. Stage the new
    /// cursor and commit it with the issuer only after encoding succeeds.
    /// Keep terminal denials even when the request itself was malformed.
    pub fn admit(
        &mut self,
        device: Device,
        policy: Policy,
        presented: SyncKey,
        last_issued: SyncKey,
        folders: &[Folder<'_>],
    ) -> Result<SyncKey, Denial> {
        self.authorize(device)?;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_FOLDERS).contains(&policy.max_folders)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        if presented != self.current || last_issued.0 < self.current.0 {
            return Err(Denial::InvalidSyncKey);
        }
        let next = SyncKey(last_issued.0.checked_add(1).ok_or(Denial::KeyExhausted)?);
        check_hierarchy(policy, folders)?;
        self.current = next;
        Ok(next)
    }
}

enum Node<'a> {
    Parent(&'a str),
    Visiting,
    Depth(usize),
}

fn check_hierarchy(policy: Policy, folders: &[Folder<'_>]) -> Result<(), Denial> {
    if folders.len() > policy.max_folders {
        return Err(Denial::TooManyFolders);
    }
    let mut nodes = HashMap::new();
    nodes
        .try_reserve(folders.len())
        .map_err(|_| Denial::Capacity)?;
    for folder in folders {
        if folder.server_id == ROOT
            || !valid_id(folder.server_id)
            || !valid_id(folder.parent_id)
            || !valid_name(folder.display_name, MAX_DISPLAY_NAME_BYTES)
            || !(1..=19).contains(&folder.folder_type)
        {
            return Err(Denial::InvalidFolder);
        }
        if nodes
            .insert(folder.server_id, Node::Parent(folder.parent_id))
            .is_some()
        {
            return Err(Denial::DuplicateServerId);
        }
    }

    // Start at every folder, including disconnected components. Cache depths
    // on the way back so shared ancestors are resolved only once.
    let mut path = Vec::new();
    path.try_reserve_exact(policy.max_depth.min(folders.len()))
        .map_err(|_| Denial::Capacity)?;
    for folder in folders {
        let mut id = folder.server_id;
        let mut depth = loop {
            if id == ROOT {
                break 0;
            }
            let node = nodes.get_mut(id).ok_or(Denial::MissingParent)?;
            match *node {
                Node::Visiting => return Err(Denial::Cycle),
                Node::Depth(depth) => break depth,
                Node::Parent(parent) => {
                    if path.len() >= policy.max_depth {
                        return Err(Denial::TooDeep);
                    }
                    path.push(id);
                    *node = Node::Visiting;
                    id = parent;
                }
            }
        };
        while let Some(ancestor) = path.pop() {
            depth = depth.checked_add(1).ok_or(Denial::TooDeep)?;
            if depth > policy.max_depth {
                return Err(Denial::TooDeep);
            }
            *nodes.get_mut(ancestor).ok_or(Denial::MissingParent)? = Node::Depth(depth);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_folders: 4,
        max_depth: 2,
    };
    const ZERO: SyncKey = SyncKey(0);
    const LAST: SyncKey = SyncKey(u64::MAX);

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture(key: SyncKey) -> (Guard, Device) {
        let device = Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        };
        (Guard::new(device.binding, key).unwrap(), device)
    }

    fn folder<'a>(server_id: &'a str, parent_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id,
            display_name: "Mail",
            folder_type: 1,
        }
    }

    #[test]
    fn terminal_evidence_preempts_policy_key_and_tree_errors_and_stays_closed() {
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (State::Revoked, RemoteWipe::Pending, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Acked, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Wiped, Denial::WipeFenced),
        ] {
            let (mut guard, live) = fixture(ZERO);
            let stopped = Device {
                state: Some(state),
                remote_wipe,
                ..live
            };
            let bad = Policy {
                max_depth: 0,
                ..POLICY
            };
            assert_eq!(
                guard.admit(stopped, bad, LAST, LAST, &[folder("a", "a")]),
                Err(reason)
            );
            assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Err(reason));
        }
    }

    #[test]
    fn foreign_evidence_cannot_close_or_consume_a_cursor() {
        let (mut guard, live) = fixture(ZERO);
        for id in [-1, 0] {
            assert!(matches!(
                Guard::new(binding(id, 2, 3, 4), ZERO),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            binding(5, 2, 3, 4),
            binding(1, 5, 3, 4),
            binding(1, 2, 5, 4),
            binding(1, 2, 3, 5),
        ] {
            for remote_wipe in [RemoteWipe::None, RemoteWipe::Pending] {
                let foreign = Device {
                    binding: other,
                    remote_wipe,
                    ..live
                };
                assert_eq!(
                    guard.admit(foreign, POLICY, ZERO, ZERO, &[]),
                    Err(Denial::BindingMismatch)
                );
            }
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(live, foreign, ZERO, ZERO, &[]),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Ok(SyncKey(1)));
    }

    #[test]
    fn empty_snapshot_still_requires_live_access_and_bounded_policy() {
        let (mut guard, live) = fixture(ZERO);
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let denied = Device { state, ..live };
            assert_eq!(
                guard.admit(denied, POLICY, ZERO, ZERO, &[]),
                Err(Denial::DeviceNotAllowed)
            );
        }
        for (max_folders, max_depth) in [(0, 1), (1, 0), (MAX_FOLDERS + 1, 1), (1, MAX_DEPTH + 1)] {
            let policy = Policy {
                max_folders,
                max_depth,
                ..POLICY
            };
            assert_eq!(
                guard.admit(live, policy, ZERO, ZERO, &[]),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Ok(SyncKey(1)));
    }

    #[test]
    fn only_the_current_hierarchy_key_works_even_when_item_syncs_intervene() {
        let (mut guard, live) = fixture(ZERO);
        let first = guard.admit(live, POLICY, ZERO, ZERO, &[]).unwrap();
        let issued = SyncKey(8);
        for key in [ZERO, SyncKey(2), issued, LAST] {
            assert_eq!(
                guard.admit(live, POLICY, key, issued, &[]),
                Err(Denial::InvalidSyncKey)
            );
        }
        assert_eq!(
            guard.admit(live, POLICY, first, ZERO, &[]),
            Err(Denial::InvalidSyncKey)
        );
        assert_eq!(
            guard.admit(live, POLICY, first, issued, &[]),
            Ok(SyncKey(9))
        );
        assert_eq!(
            guard.admit(live, POLICY, first, SyncKey(9), &[]),
            Err(Denial::InvalidSyncKey)
        );
    }

    #[test]
    fn issuer_exhaustion_never_wraps_or_consumes_the_cursor() {
        let key = SyncKey(u64::MAX - 1);
        let (mut guard, live) = fixture(key);
        assert_eq!(
            guard.admit(live, POLICY, key, LAST, &[folder("x", "x")]),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(guard.current, key);
        assert_eq!(guard.admit(live, POLICY, key, key, &[]), Ok(LAST));
        assert_eq!(
            guard.admit(live, POLICY, LAST, LAST, &[]),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(guard.current, LAST);
    }

    #[test]
    fn counts_the_whole_unordered_snapshot_and_checks_cached_ancestor_depth() {
        let (mut guard, live) = fixture(ZERO);
        let tree = [
            folder("b", "a"),
            folder("a", ROOT),
            folder("c", "a"),
            folder("d", ROOT),
        ];
        let tighter = Policy {
            max_folders: 3,
            ..POLICY
        };
        assert_eq!(
            guard.admit(live, tighter, ZERO, ZERO, &tree),
            Err(Denial::TooManyFolders)
        );
        let first = guard.admit(live, POLICY, ZERO, ZERO, &tree).unwrap();
        let mut moved = [folder("a", ROOT), folder("b", "a"), folder("c", "b")];
        for _ in 0..2 {
            assert_eq!(
                guard.admit(live, POLICY, first, first, &moved),
                Err(Denial::TooDeep)
            );
            moved.reverse();
        }
        assert_eq!(
            guard.admit(live, POLICY, first, first, &tree),
            Ok(SyncKey(2))
        );
    }

    #[test]
    fn full_wire_snapshot_accepts_exact_limits_and_refuses_one_more() {
        let (mut guard, live) = fixture(ZERO);
        let policy = Policy {
            max_folders: MAX_FOLDERS,
            max_depth: MAX_DEPTH,
            ..POLICY
        };
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|n| n.to_string()).collect();
        let mut tree = Vec::new();
        let mut parent = ROOT;
        for id in ids.iter().take(MAX_DEPTH) {
            tree.push(folder(id, parent));
            parent = id;
        }
        tree.reverse();
        tree.extend(ids.iter().skip(MAX_DEPTH).map(|id| folder(id, ROOT)));
        let key = guard.admit(live, policy, ZERO, ZERO, &tree).unwrap();
        tree.push(folder("extra", ROOT));
        assert_eq!(
            guard.admit(live, policy, key, key, &tree),
            Err(Denial::TooManyFolders)
        );
        tree.truncate(MAX_DEPTH);
        tree.push(folder("extra", parent));
        assert_eq!(
            guard.admit(live, policy, key, key, &tree),
            Err(Denial::TooDeep)
        );
        assert_eq!(guard.current, key);
    }

    #[test]
    fn rejects_self_links_disconnected_cycles_orphans_and_conflicting_ids() {
        let (mut guard, live) = fixture(ZERO);
        let root = folder("r", ROOT);
        for (tree, reason) in [
            (vec![folder("a", "a")], Denial::Cycle),
            (
                vec![root, folder("a", "b"), folder("b", "a")],
                Denial::Cycle,
            ),
            (vec![root, folder("a", "absent")], Denial::MissingParent),
            (vec![root, root], Denial::DuplicateServerId),
            (
                vec![root, folder("a", ROOT), folder("a", "r")],
                Denial::DuplicateServerId,
            ),
        ] {
            assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &tree), Err(reason));
        }
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[root]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn spaces_are_allowed_in_display_names_but_not_folder_ids() {
        let (mut guard, live) = fixture(ZERO);
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[folder("Team Mail", ROOT)]),
            Err(Denial::InvalidFolder)
        );
        let valid = Folder {
            display_name: "Team Mail",
            ..folder("Team", ROOT)
        };
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[valid]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn fields_are_bounded_single_lines_and_root_is_reserved() {
        let (mut guard, live) = fixture(ZERO);
        let root = folder("a", ROOT);
        let long = "x".repeat(257);
        for text in [
            "",
            " ",
            " Inbox",
            "Inbox ",
            "In\u{200b}box",
            "In\u{fe0f}box",
            "x\n",
            "x\r",
            "x\t",
            "x\0",
            "x\u{061c}",
            "x\u{200f}",
            "x\u{202e}",
            "x\u{2066}",
            "x\u{2028}",
            "x\u{2029}",
            &long,
        ] {
            for bad in [
                folder(text, ROOT),
                folder("a", text),
                Folder {
                    display_name: text,
                    ..root
                },
            ] {
                assert_eq!(
                    guard.admit(live, POLICY, ZERO, ZERO, &[bad]),
                    Err(Denial::InvalidFolder)
                );
            }
        }
        for bad in [
            folder(ROOT, ROOT),
            Folder {
                folder_type: 0,
                ..root
            },
            Folder {
                folder_type: 20,
                ..root
            },
        ] {
            assert_eq!(
                guard.admit(live, POLICY, ZERO, ZERO, &[bad]),
                Err(Denial::InvalidFolder)
            );
        }
        let name = "\u{1f4c1}".repeat(256);
        let valid = Folder {
            display_name: &name,
            ..root
        };
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[valid]),
            Ok(SyncKey(1))
        );
    }
}
