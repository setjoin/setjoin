//! Admission for an already provisioned ActiveSync hierarchy. Serialize one
//! guard per binding with the device-wide key issuer and access changes.
//! Supply the complete authorized mailbox snapshot before the command. The
//! host owns provisioning, fresh folder grants and atomic persistence of the
//! mailbox operation, response and new cursor. Replay terminal events before
//! serving requests after recovery, even for operations that failed.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::{Enrollment, State};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    eas_folder_sync::{Command, Folder, Request, SyncKey, MAX_DEPTH, MAX_FOLDERS},
    eas_sync::RemoteWipe,
};
use std::collections::HashMap;

const ROOT: &str = "0";
const MAX_ID_BYTES: usize = 256;
const MAX_NAME_CHARS: usize = 256;
pub const MAX_DISPLAY_NAME_BYTES: usize = MAX_NAME_CHARS * 4;

/// Enrollment binds the owner, canonical device ID and nonzero enrollment
/// generation. The user and mailbox share a separate authority generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub enrollment: Enrollment,
    pub generation: Generation,
}

/// Committed server evidence independent of the requesting principal.
/// Missing or stale device state must be supplied as None.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

/// Inclusive tenant limits. The synthetic root contributes zero folders
/// and zero depth. Names must also fit the wire limit of 256 Unicode scalars.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_folders: usize,
    pub max_depth: usize,
    pub max_display_name_bytes: usize,
}

/// Construct afresh from the two sealed principals for each command.
pub struct Access {
    device: Device,
    domain_id: Option<i64>,
    actor: ActorId,
    mailbox_id: MailboxId,
    generation: Generation,
    direct: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal, device: Device) -> Self {
        Self {
            device,
            domain_id: user.domain_id(),
            actor: user.user(),
            mailbox_id: mailbox.mailbox(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox_id != binding.mailbox_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Fixed reasons only. Never include request fields, principals or keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidSyncKey,
    KeyExhausted,
    UnsupportedCommand,
    InvalidFolder,
    DuplicateId,
    MissingParent,
    FolderNotFound,
    ProtectedFolder,
    Cycle,
    TooDeep,
    TooManyFolders,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    current: SyncKey,
    last_now: i64,
}

impl Guard {
    /// Restore the committed hierarchy key. Bootstrap is outside this guard.
    pub fn new(binding: Binding, current: SyncKey) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if current.0 == 0 {
            return Err(Denial::InvalidSyncKey);
        }
        Ok(Self {
            binding,
            closed: None,
            current,
            last_now: 0,
        })
    }

    /// Feed terminal events even without an active request or valid user.
    /// Only the first matching terminal reason is retained. An open fence
    /// alone grants no access.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match (device.remote_wipe, device.state) {
            (RemoteWipe::Pending | RemoteWipe::Acked | RemoteWipe::Wiped, _)
            | (
                _,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)),
            ) => Denial::WipeFenced,
            (_, Some(State::Revoked)) => Denial::Revoked,
            (
                RemoteWipe::None,
                None | Some(State::Allowed | State::Blocked | State::Quarantined),
            ) => return Ok(()),
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Only the decoded request comes from the client. Other collections
    /// may have advanced the trusted issuer beyond this hierarchy's cursor.
    /// Supply nondecreasing server Unix seconds. A denial never consumes a
    /// key or advances the clock floor.
    pub fn admit(
        &mut self,
        access: Access,
        policy: Policy,
        request: Request<'_>,
        last_issued: SyncKey,
        folders: &[Folder<'_>],
        now: i64,
    ) -> Result<SyncKey, Denial> {
        self.observe(access.device)?;
        access.require_direct_user(self.binding)?;
        if access.device.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if access.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_FOLDERS).contains(&policy.max_folders)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_DISPLAY_NAME_BYTES).contains(&policy.max_display_name_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if request.sync_key != self.current || last_issued.0 < self.current.0 {
            return Err(Denial::InvalidSyncKey);
        }
        let next = SyncKey(last_issued.0.checked_add(1).ok_or(Denial::KeyExhausted)?);
        policy.check_hierarchy(request.command, folders)?;
        self.current = next;
        self.last_now = now;
        Ok(next)
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && !id.contains(char::is_whitespace)
        && !id.contains(forbidden)
}

fn mutable_type(kind: u8) -> bool {
    matches!(kind, 1 | 12..=17)
}

enum Node<'a> {
    Parent(&'a str),
    Visiting,
    Resolved { depth: usize, deleted: bool },
}

pub(crate) fn valid_name(name: &str, max_bytes: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_bytes
        && name.trim() == name
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.contains(forbidden)
}

impl Policy {
    fn check_hierarchy(self, command: Command<'_>, folders: &[Folder<'_>]) -> Result<(), Denial> {
        if folders.len() > self.max_folders {
            return Err(Denial::TooManyFolders);
        }
        let (deleting, creating_under) = match command {
            Command::FolderSync => (None, None),
            Command::FolderCreate {
                parent_id,
                display_name,
                folder_type,
            } => {
                if folders.len() >= self.max_folders {
                    return Err(Denial::TooManyFolders);
                }
                if !valid_id(parent_id)
                    || !valid_name(display_name, self.max_display_name_bytes)
                    || !mutable_type(folder_type)
                {
                    return Err(Denial::InvalidFolder);
                }
                (None, Some(parent_id))
            }
            Command::FolderDelete { server_id } => {
                if !valid_id(server_id) || server_id == ROOT {
                    return Err(Denial::InvalidFolder);
                }
                (Some(server_id), None)
            }
            Command::FolderUpdate { .. } => return Err(Denial::UnsupportedCommand),
        };

        let mut nodes = HashMap::new();
        nodes
            .try_reserve(folders.len())
            .map_err(|_| Denial::Capacity)?;
        for f in folders {
            if f.server_id == ROOT
                || !valid_id(f.server_id)
                || !valid_id(f.parent_id)
                || !valid_name(f.display_name, self.max_display_name_bytes)
                || !(1..=19).contains(&f.folder_type)
            {
                return Err(Denial::InvalidFolder);
            }
            if nodes
                .insert(f.server_id, Node::Parent(f.parent_id))
                .is_some()
            {
                return Err(Denial::DuplicateId);
            }
        }
        if deleting.is_some_and(|id| !nodes.contains_key(id)) {
            return Err(Denial::FolderNotFound);
        }

        // Walk every component iteratively. Cache both depth and membership
        // in the deleted subtree, so even protected descendants block deletion.
        let mut path = Vec::new();
        path.try_reserve_exact(self.max_depth)
            .map_err(|_| Denial::Capacity)?;
        for f in folders {
            let mut id = f.server_id;
            let (mut depth, mut deleted) = loop {
                if id == ROOT {
                    break (0_usize, false);
                }
                let node = nodes.get_mut(id).ok_or(Denial::MissingParent)?;
                match *node {
                    Node::Visiting => return Err(Denial::Cycle),
                    Node::Resolved { depth, deleted } => break (depth, deleted),
                    Node::Parent(parent) => {
                        if path.len() >= self.max_depth {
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
                if depth > self.max_depth {
                    return Err(Denial::TooDeep);
                }
                deleted |= deleting == Some(ancestor);
                *nodes.get_mut(ancestor).ok_or(Denial::MissingParent)? =
                    Node::Resolved { depth, deleted };
            }
            if deleted && !mutable_type(f.folder_type) {
                return Err(Denial::ProtectedFolder);
            }
        }
        if let Some(parent) = creating_under.filter(|id| *id != ROOT) {
            match nodes.get(parent) {
                Some(Node::Resolved { depth, .. }) if *depth < self.max_depth => {}
                Some(Node::Resolved { .. }) => return Err(Denial::TooDeep),
                _ => return Err(Denial::MissingParent),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::WipeLevel;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_folders: 4,
        max_depth: 2,
        max_display_name_bytes: 8,
    };
    const KEY: SyncKey = SyncKey(7);
    const SYNC: Request<'static> = Request {
        sync_key: KEY,
        command: Command::FolderSync,
    };
    const DELETE: Command<'static> = Command::FolderDelete { server_id: "a" };

    fn enrollment(owner: i64, device: i64, epoch: u64) -> Enrollment {
        Enrollment::new(ActorId::new(owner).unwrap(), device, epoch).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            mailbox_id: MailboxId::new(2).unwrap(),
            enrollment: enrollment(3, 4, 5),
            generation: Generation(6),
        }
    }

    fn access() -> Access {
        let b = binding();
        Access {
            device: Device {
                binding: b,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            actor: b.enrollment.owner,
            domain_id: Some(b.tenant_id),
            generation: b.generation,
            mailbox_id: b.mailbox_id,
            direct: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), KEY).unwrap()
    }

    fn folder<'a>(server_id: &'a str, parent_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id,
            display_name: "Mail",
            folder_type: 12,
        }
    }

    fn create<'a>(parent_id: &'a str, display_name: &'a str) -> Command<'a> {
        Command::FolderCreate {
            parent_id,
            display_name,
            folder_type: 12,
        }
    }

    #[test]
    fn only_matching_evidence_can_set_or_read_a_terminal_latch() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(invalid, KEY),
                Err(Denial::BindingMismatch)
            ));
        }
        let mut g = guard();
        for binding in [
            Binding { tenant_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                enrollment: enrollment(9, 4, 5),
                ..b
            },
            Binding {
                enrollment: enrollment(3, 9, 5),
                ..b
            },
            Binding {
                enrollment: enrollment(3, 4, 9),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let foreign = Device {
                binding,
                remote_wipe: RemoteWipe::Pending,
                ..access().device
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            let mut closed = guard();
            assert_eq!(
                closed.observe(Device {
                    state: Some(State::Revoked),
                    ..access().device
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(closed.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(closed.observe(access().device), Err(Denial::Revoked));
        }
        assert_eq!(g.admit(access(), POLICY, SYNC, KEY, &[], 0), Ok(SyncKey(8)));
    }

    #[test]
    fn first_terminal_fact_survives_invalid_caller_clock_policy_key_and_later_events() {
        use Denial::{Revoked, WipeFenced};
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (None, RemoteWipe::Pending, WipeFenced),
            (Some(State::Blocked), RemoteWipe::Acked, WipeFenced),
            (Some(State::Revoked), RemoteWipe::Wiped, WipeFenced),
        ] {
            let mut g = guard();
            let mut bad = access();
            bad.device.state = state;
            bad.device.remote_wipe = remote_wipe;
            bad.direct = false;
            bad.domain_id = None;
            let policy = Policy {
                tenant_id: 9,
                max_depth: 0,
                ..POLICY
            };
            assert_eq!(g.admit(bad, policy, SYNC, SyncKey(0), &[], -1), Err(reason));
            for state in [
                None,
                Some(State::Blocked),
                Some(State::Revoked),
                Some(State::WipeRequested(None)),
            ] {
                let mut later = access();
                later.device.state = state;
                assert_eq!(g.admit(later, POLICY, SYNC, KEY, &[], -1), Err(reason));
            }
            assert_eq!(g.admit(access(), POLICY, SYNC, KEY, &[], 1), Err(reason));
            assert_eq!(g.current, KEY);
        }
        // Quarantined is recoverable on the same enrollment and never latches closed.
        let mut g = guard();
        let mut quarantined = access();
        quarantined.device.state = Some(State::Quarantined);
        assert_eq!(g.observe(quarantined.device), Ok(()));
        assert_eq!(
            g.admit(quarantined, POLICY, SYNC, KEY, &[], 0),
            Err(Denial::Quarantined)
        );
        assert_eq!(g.closed, None);
        assert_eq!(g.admit(access(), POLICY, SYNC, KEY, &[], 1), Ok(SyncKey(8)));
    }

    #[test]
    fn direct_owner_and_current_device_are_required_even_for_empty_sync() {
        let mut g = guard();
        for invalid in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                actor: ActorId::new(9).unwrap(),
                ..access()
            },
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(9),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(9),
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(invalid, POLICY, SYNC, KEY, &[], 1),
                Err(Denial::Forbidden)
            );
        }
        for state in [None, Some(State::Blocked)] {
            let mut unavailable = access();
            unavailable.device.state = state;
            assert_eq!(
                g.admit(unavailable, POLICY, SYNC, KEY, &[], 1),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert_eq!(g.admit(access(), POLICY, SYNC, KEY, &[], 0), Ok(SyncKey(8)));
    }

    #[test]
    fn invalid_policy_and_clock_never_advance_the_cursor_or_time_floor() {
        let mut g = guard();
        for policy in [
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_folders: 0,
                ..POLICY
            },
            Policy {
                max_folders: MAX_FOLDERS + 1,
                ..POLICY
            },
            Policy {
                max_display_name_bytes: 0,
                ..POLICY
            },
            Policy {
                max_display_name_bytes: MAX_DISPLAY_NAME_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(access(), policy, SYNC, KEY, &[], i64::MAX),
                Err(Denial::InvalidPolicy)
            );
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(access(), foreign, SYNC, KEY, &[], 99),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            g.admit(access(), POLICY, SYNC, KEY, &[], -1),
            Err(Denial::InvalidClock)
        );
        let key = g.admit(access(), POLICY, SYNC, KEY, &[], 5).unwrap();
        let request = Request {
            sync_key: key,
            ..SYNC
        };
        assert_eq!(
            g.admit(access(), POLICY, request, key, &[], 4),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.admit(access(), POLICY, request, key, &[], 5),
            Ok(SyncKey(9))
        );
    }

    #[test]
    fn all_commands_share_one_nonzero_single_use_hierarchy_key() {
        assert!(matches!(
            Guard::new(binding(), SyncKey(0)),
            Err(Denial::InvalidSyncKey)
        ));
        let mut g = guard();
        let mut current = KEY;
        let mut tree = Vec::new();
        for command in [Command::FolderSync, create(ROOT, "Mail"), DELETE] {
            let request = Request {
                sync_key: current,
                command,
            };
            let issuer = SyncKey(current.0 + 3);
            for key in [
                SyncKey(0),
                SyncKey(current.0 - 1),
                issuer,
                SyncKey(u64::MAX),
            ] {
                let wrong = Request {
                    sync_key: key,
                    command,
                };
                assert_eq!(
                    g.admit(access(), POLICY, wrong, issuer, &tree, 1),
                    Err(Denial::InvalidSyncKey)
                );
            }
            assert_eq!(
                g.admit(access(), POLICY, request, SyncKey(current.0 - 1), &tree, 1),
                Err(Denial::InvalidSyncKey)
            );
            current = g
                .admit(access(), POLICY, request, issuer, &tree, 1)
                .unwrap();
            assert_eq!(current, SyncKey(issuer.0 + 1));
            assert_eq!(
                g.admit(access(), POLICY, request, current, &tree, 1),
                Err(Denial::InvalidSyncKey)
            );
            if matches!(command, Command::FolderCreate { .. }) {
                tree.push(folder("a", ROOT));
            }
        }
    }

    #[test]
    fn key_exhaustion_precedes_hierarchy_work_and_never_wraps() {
        let mut g = guard();
        let last = SyncKey(u64::MAX);
        assert_eq!(
            g.admit(access(), POLICY, SYNC, last, &[folder("x", "x")], 1),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(
            g.admit(access(), POLICY, SYNC, SyncKey(u64::MAX - 1), &[], 0),
            Ok(last)
        );
        let end = Request {
            sync_key: last,
            ..SYNC
        };
        assert_eq!(
            g.admit(access(), POLICY, end, last, &[], 0),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(g.current, last);
    }

    #[test]
    fn count_and_depth_include_unchanged_branches_and_the_new_folder() {
        let mut g = guard();
        let a = folder("a", ROOT);
        let b = folder("b", "a");
        let c = folder("c", "b");
        let full = [b, a, folder("c", ROOT), folder("d", "a")];
        for (command, tree, denial) in [
            (Command::FolderSync, vec![a, b, c], Denial::TooDeep),
            (Command::FolderSync, vec![c, b, a], Denial::TooDeep),
            (create("b", "ok"), vec![b, a], Denial::TooDeep),
            (create("missing", "ok"), vec![a], Denial::MissingParent),
            (create(ROOT, "ok"), full.to_vec(), Denial::TooManyFolders),
            (DELETE, vec![a, b, c], Denial::TooDeep),
        ] {
            let request = Request { command, ..SYNC };
            assert_eq!(
                g.admit(access(), POLICY, request, KEY, &tree, 10),
                Err(denial)
            );
        }
        let create_last = Request {
            command: create("a", "ok"),
            ..SYNC
        };
        let key = g
            .admit(
                access(),
                POLICY,
                create_last,
                KEY,
                &[b, a, folder("c", ROOT)],
                0,
            )
            .unwrap();
        let sync = Request {
            sync_key: key,
            ..SYNC
        };
        assert_eq!(
            g.admit(access(), POLICY, sync, key, &full, 1),
            Ok(SyncKey(9))
        );
    }

    #[test]
    fn full_wire_limits_and_one_over() {
        let mut g = guard();
        let policy = Policy {
            tenant_id: 1,
            max_depth: MAX_DEPTH,
            max_folders: MAX_FOLDERS,
            max_display_name_bytes: MAX_DISPLAY_NAME_BYTES,
        };
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|n| n.to_string()).collect();
        let name = "\u{1f4c1}".repeat(MAX_NAME_CHARS);
        let mut tree = Vec::new();
        let mut parent = ROOT;
        for id in ids.iter().take(MAX_DEPTH) {
            tree.push(Folder {
                display_name: &name,
                ..folder(id, parent)
            });
            parent = id;
        }
        tree.reverse();
        tree.extend(ids.iter().skip(MAX_DEPTH).map(|id| folder(id, ROOT)));
        let key = g.admit(access(), policy, SYNC, KEY, &tree, 0).unwrap();
        let sync = Request {
            sync_key: key,
            ..SYNC
        };
        tree.push(folder("extra", ROOT));
        assert_eq!(
            g.admit(access(), policy, sync, key, &tree, 0),
            Err(Denial::TooManyFolders)
        );
        tree.truncate(MAX_DEPTH);
        tree.push(folder("extra", parent));
        assert_eq!(
            g.admit(access(), policy, sync, key, &tree, 0),
            Err(Denial::TooDeep)
        );
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        let request = Request {
            command: create(ROOT, &long),
            ..sync
        };
        assert_eq!(
            g.admit(access(), policy, request, key, &[], 0),
            Err(Denial::InvalidFolder)
        );
    }

    #[test]
    fn every_command_refuses_disconnected_cycles_orphans_and_ambiguous_ids() {
        let mut g = guard();
        let a = folder("a", ROOT);
        for (tree, reason) in [
            (vec![a, folder("b", "b")], Denial::Cycle),
            (vec![a, folder("b", "c"), folder("c", "b")], Denial::Cycle),
            (vec![a, folder("b", "x")], Denial::MissingParent),
            (vec![a, folder("a", "b")], Denial::DuplicateId),
            (vec![a, folder(ROOT, ROOT)], Denial::InvalidFolder),
            (
                vec![
                    a,
                    Folder {
                        folder_type: 20,
                        ..folder("b", ROOT)
                    },
                ],
                Denial::InvalidFolder,
            ),
        ] {
            for command in [Command::FolderSync, create(ROOT, "Mail"), DELETE] {
                let request = Request { command, ..SYNC };
                assert_eq!(
                    g.admit(access(), POLICY, request, KEY, &tree, 1),
                    Err(reason)
                );
            }
        }
        assert_eq!(g.current, KEY);
    }

    #[test]
    fn mutation_requires_legal_type_and_existing_unprotected_subtree() {
        let a = folder("a", ROOT);
        let b = folder("b", "a");
        for folder_type in [2, 11, 18, 19] {
            let protected = Folder { folder_type, ..b };
            for tree in [[a, protected], [protected, a]] {
                assert_eq!(
                    POLICY.check_hierarchy(DELETE, &tree),
                    Err(Denial::ProtectedFolder)
                );
            }
            let create = Command::FolderCreate {
                parent_id: ROOT,
                display_name: "Mail",
                folder_type,
            };
            assert_eq!(
                POLICY.check_hierarchy(create, &[]),
                Err(Denial::InvalidFolder)
            );
            let root = Folder { folder_type, ..a };
            assert_eq!(
                POLICY.check_hierarchy(DELETE, &[root]),
                Err(Denial::ProtectedFolder)
            );
        }
        let root_delete = Command::FolderDelete { server_id: ROOT };
        let update = Command::FolderUpdate {
            server_id: "a",
            parent_id: ROOT,
            display_name: "Mail",
        };
        assert_eq!(
            POLICY.check_hierarchy(root_delete, &[a]),
            Err(Denial::InvalidFolder)
        );
        assert_eq!(
            POLICY.check_hierarchy(DELETE, &[]),
            Err(Denial::FolderNotFound)
        );
        assert_eq!(
            POLICY.check_hierarchy(update, &[a]),
            Err(Denial::UnsupportedCommand)
        );
        let unrelated = Folder {
            folder_type: 2,
            ..folder("c", ROOT)
        };
        assert_eq!(POLICY.check_hierarchy(DELETE, &[b, unrelated, a]), Ok(()));
    }

    #[test]
    fn single_line_filter_applies_to_every_name_and_id() {
        let a = folder("a", ROOT);
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for bad in [
            "",
            " ",
            "x\0",
            "x\t",
            "x\r",
            "x\n",
            "x\u{7f}",
            "x\u{85}",
            "x\u{9f}",
            "x\u{ad}",
            "x\u{034f}",
            "x\u{061c}",
            "x\u{115f}",
            "x\u{1160}",
            "x\u{180e}",
            "x\u{200b}",
            "x\u{200f}",
            "x\u{2028}",
            "x\u{2029}",
            "x\u{202e}",
            "x\u{2066}",
            "x\u{2069}",
            "x\u{2800}",
            "x\u{3164}",
            "x\u{fe00}",
            "x\u{fe0f}",
            "x\u{feff}",
            "x\u{ffa0}",
            "x\u{e0100}",
            "x\u{e01ef}",
            "x\u{e0fff}",
            &long,
        ] {
            for f in [
                folder(bad, ROOT),
                folder("a", bad),
                Folder {
                    display_name: bad,
                    ..a
                },
            ] {
                assert_eq!(
                    POLICY.check_hierarchy(Command::FolderSync, &[f]),
                    Err(Denial::InvalidFolder)
                );
            }
            for command in [
                create(ROOT, bad),
                create(bad, "Mail"),
                Command::FolderDelete { server_id: bad },
            ] {
                assert_eq!(
                    POLICY.check_hierarchy(command, &[a]),
                    Err(Denial::InvalidFolder)
                );
            }
        }
    }

    #[test]
    fn byte_limit_is_inclusive_and_denials_never_echo_inputs() {
        let mut g = guard();
        let exact = "\u{1f4c1}\u{1f4c1}";
        let over = format!("{exact}x");
        for name in [over.as_str(), "private@example.invalid"] {
            let request = Request {
                command: create(ROOT, name),
                ..SYNC
            };
            let reason = g.admit(access(), POLICY, request, KEY, &[], 0).unwrap_err();
            assert_eq!(format!("{reason:?}"), "InvalidFolder");
            let existing = Folder {
                display_name: name,
                ..folder("a", ROOT)
            };
            assert_eq!(
                g.admit(access(), POLICY, SYNC, KEY, &[existing], 0),
                Err(Denial::InvalidFolder)
            );
        }
        let request = Request {
            command: create(ROOT, exact),
            ..SYNC
        };
        assert_eq!(
            g.admit(access(), POLICY, request, KEY, &[], 0),
            Ok(SyncKey(8))
        );
    }
}
