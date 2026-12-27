//! RFC 9208 STORAGE and MESSAGE admission for one authenticated mailbox.
//!
//! Serialize commands on one guard. The host supplies a complete, locked
//! snapshot, authorized folder bindings and the exact charges of distinct
//! MOVE targets. Root names are opaque, including the empty default name.
//! Each charge belongs directly to one node and counts once at each ancestor.
//!
//! This guard only models the reservation. Recheck authority and quota in
//! the durable transaction. Commit or roll back on a confirmed outcome. On
//! uncertainty discard the snapshot and reload before admitting more work.
#![forbid(unsafe_code)]

use crate::multiappend_batch_plan::MAX_LITERAL_BYTES;
pub use crate::notify_event_guard::Folder;
use crate::quota_move::QuotaResource;
use std::{collections::HashMap, sync::Arc};

pub const MAX_ROOTS: usize = 64;
/// Includes both the bound root and the topmost ancestor.
pub const MAX_DEPTH: usize = 16;
pub const MAX_BINDINGS: usize = 4096;
pub const MAX_PENDING: usize = 1024;
const MAX_NAME_BYTES: usize = 4096;
const MAX_MOVE_MESSAGES: u64 = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
    pub mailbox_id: i64,
}

impl Scope {
    fn contains(self, folder: Folder) -> bool {
        folder.tenant_id == self.tenant_id
            && folder.key.user_id == self.user_id
            && folder.key.mailbox_id == self.mailbox_id
            && folder.key.tag_id > 0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    /// STORAGE units of 1024 octets, as in quota_move::SourceMessage.
    pub storage: u64,
    pub messages: u64,
}

impl Usage {
    fn add(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            storage: self
                .storage
                .checked_add(other.storage)
                .ok_or(Error::Overflow)?,
            messages: self
                .messages
                .checked_add(other.messages)
                .ok_or(Error::Overflow)?,
        })
    }

    fn sub(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            storage: self
                .storage
                .checked_sub(other.storage)
                .ok_or(Error::Underflow)?,
            messages: self
                .messages
                .checked_sub(other.messages)
                .ok_or(Error::Underflow)?,
        })
    }
}

/// Committed usage includes all descendants and may already exceed a limit.
/// None explicitly omits a local limit. Zero is a hard limit. Neither clears
/// an ancestor's limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Root<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub parent: Option<&'a str>,
    pub used: Usage,
    pub storage_limit: Option<u64>,
    pub message_limit: Option<u64>,
}

impl Root<'_> {
    fn check(&self, projected: Usage) -> Result<(), Error> {
        if self
            .storage_limit
            .is_some_and(|max| projected.storage > max)
        {
            return Err(Error::OverQuota(QuotaResource::Storage));
        }
        if self
            .message_limit
            .is_some_and(|max| projected.messages > max)
        {
            return Err(Error::OverQuota(QuotaResource::Message));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Ordinary,
    Trash,
    DeletedItems,
}

/// Bind special-use roles from trusted metadata, never from a display name.
#[derive(Clone, Copy, Debug)]
pub struct Binding<'a> {
    pub folder: Folder,
    pub root: &'a str,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidRoot,
    InvalidBinding,
    TooDeep,
    InvalidCharge,
    Capacity,
    Overflow,
    Underflow,
    OverQuota(QuotaResource),
    UnknownReservation,
}

#[derive(Clone, Copy)]
struct Node<'a> {
    root: Root<'a>,
    reserved: Usage,
    // Direct usage excluding children and in-flight MOVE sources. No other
    // command can spend a pending release, even at an intermediate node.
    available: Usage,
}

struct Plan {
    source: Vec<usize>,
    destination: Vec<usize>,
    charge: Usage,
    escape: bool,
}

/// Opaque identity. Even identical commands on identical snapshots receive
/// distinct handles. A settled handle cannot match a later reservation.
#[must_use = "commit or roll back the reservation"]
pub struct Reservation(Arc<Plan>);

pub struct Guard<'a> {
    scope: Scope,
    nodes: Vec<Node<'a>>,
    by_name: HashMap<&'a str, usize>,
    bindings: HashMap<i64, Binding<'a>>,
    pending: Vec<Arc<Plan>>,
}

fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES && !name.chars().any(char::is_control)
}

impl<'a> Guard<'a> {
    pub fn new(scope: Scope, roots: &[Root<'a>], bindings: &[Binding<'a>]) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.user_id <= 0 || scope.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if roots.is_empty() || roots.len() > MAX_ROOTS {
            return Err(Error::InvalidRoot);
        }
        if bindings.is_empty() || bindings.len() > MAX_BINDINGS {
            return Err(Error::InvalidBinding);
        }
        let mut guard = Self {
            scope,
            nodes: Vec::with_capacity(roots.len()),
            by_name: HashMap::with_capacity(roots.len()),
            bindings: HashMap::with_capacity(bindings.len()),
            pending: Vec::new(),
        };
        for &root in roots {
            if root.scope != scope {
                return Err(Error::InvalidScope);
            }
            if !valid_name(root.name)
                || root.parent.is_some_and(|name| !valid_name(name))
                || guard.by_name.insert(root.name, guard.nodes.len()).is_some()
            {
                return Err(Error::InvalidRoot);
            }
            guard.nodes.push(Node {
                root,
                reserved: Usage::default(),
                available: root.used,
            });
        }
        // Validate even unbound branches. Subtract immediate children once,
        // independent of snapshot order, to isolate each node's own balance.
        for root in roots {
            let path = guard.path(root.name)?;
            if let Some(&parent) = path.get(1) {
                let node = guard.nodes.get_mut(parent).ok_or(Error::InvalidRoot)?;
                node.available = node.available.sub(root.used)?;
            }
        }
        for &binding in bindings {
            if !scope.contains(binding.folder) {
                return Err(Error::InvalidScope);
            }
            if !valid_name(binding.root)
                || !guard.by_name.contains_key(binding.root)
                || guard
                    .bindings
                    .insert(binding.folder.key.tag_id, binding)
                    .is_some()
            {
                return Err(Error::InvalidBinding);
            }
        }
        Ok(guard)
    }

    fn path(&self, name: &str) -> Result<Vec<usize>, Error> {
        let mut path = Vec::new();
        let mut next = Some(name);
        while let Some(current) = next {
            let &index = self.by_name.get(current).ok_or(Error::InvalidRoot)?;
            if path.contains(&index) {
                return Err(Error::InvalidRoot);
            }
            if path.len() >= MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            path.push(index);
            next = self.nodes.get(index).ok_or(Error::InvalidRoot)?.root.parent;
        }
        Ok(path)
    }

    fn binding(&self, folder: Folder) -> Result<Binding<'a>, Error> {
        if !self.scope.contains(folder) {
            return Err(Error::InvalidScope);
        }
        self.bindings
            .get(&folder.key.tag_id)
            .copied()
            .ok_or(Error::InvalidBinding)
    }

    /// Committed usage and additional pending charges, in that order.
    pub fn usage(&self, scope: Scope, name: &str) -> Result<(Usage, Usage), Error> {
        if scope != self.scope {
            return Err(Error::InvalidScope);
        }
        if !valid_name(name) {
            return Err(Error::InvalidRoot);
        }
        self.by_name
            .get(name)
            .and_then(|&index| self.nodes.get(index))
            .map(|n| (n.root.used, n.reserved))
            .ok_or(Error::InvalidRoot)
    }

    pub fn reserve_append(
        &mut self,
        folder: Folder,
        literal_bytes: u64,
    ) -> Result<Reservation, Error> {
        let target = self.binding(folder)?;
        if !(1..=MAX_LITERAL_BYTES).contains(&literal_bytes) {
            return Err(Error::InvalidCharge);
        }
        self.reserve(Plan {
            source: Vec::new(),
            destination: self.path(target.root)?,
            charge: Usage {
                storage: literal_bytes.div_ceil(1024),
                messages: 1,
            },
            escape: false,
        })
    }

    /// Use the existing STORAGE charge, never a client-supplied size. Only a
    /// MOVE to Trash or Deleted Items can cross an already exceeded shared
    /// limit. All newly charged nodes still have to fit.
    pub fn reserve_move(
        &mut self,
        from: Folder,
        to: Folder,
        charge: Usage,
    ) -> Result<Reservation, Error> {
        let source = self.binding(from)?;
        let target = self.binding(to)?;
        if from == to || charge.storage == 0 || !(1..=MAX_MOVE_MESSAGES).contains(&charge.messages)
        {
            return Err(Error::InvalidCharge);
        }
        self.reserve(Plan {
            source: self.path(source.root)?,
            destination: self.path(target.root)?,
            charge,
            escape: matches!(target.role, Role::Trash | Role::DeletedItems),
        })
    }

    fn reserve(&mut self, plan: Plan) -> Result<Reservation, Error> {
        if self.pending.len() >= MAX_PENDING {
            return Err(Error::Capacity);
        }
        // Stage on a bounded copy. No ancestor failure can publish a prefix.
        let mut nodes = self.nodes.clone();
        if let Some(&source) = plan.source.first() {
            let node = nodes.get_mut(source).ok_or(Error::InvalidRoot)?;
            node.available = node.available.sub(plan.charge)?;
        }
        for &index in &plan.destination {
            let node = nodes.get_mut(index).ok_or(Error::InvalidRoot)?;
            if !plan.source.contains(&index) {
                node.reserved = node.reserved.add(plan.charge)?;
            } else if plan.escape {
                continue;
            }
            node.root.check(node.root.used.add(node.reserved)?)?;
        }
        let token = Arc::new(plan);
        self.pending.push(Arc::clone(&token));
        self.nodes = nodes;
        Ok(Reservation(token))
    }

    pub fn commit(&mut self, reservation: &Reservation) -> Result<(), Error> {
        self.settle(reservation, true)
    }

    pub fn rollback(&mut self, reservation: &Reservation) -> Result<(), Error> {
        self.settle(reservation, false)
    }

    fn settle(&mut self, reservation: &Reservation, commit: bool) -> Result<(), Error> {
        let plan = &reservation.0;
        let slot = self
            .pending
            .iter()
            .position(|p| Arc::ptr_eq(p, plan))
            .ok_or(Error::UnknownReservation)?;
        let mut nodes = self.nodes.clone();
        for &index in &plan.destination {
            if !plan.source.contains(&index) {
                let node = nodes.get_mut(index).ok_or(Error::InvalidRoot)?;
                node.reserved = node.reserved.sub(plan.charge)?;
                if commit {
                    node.root.used = node.root.used.add(plan.charge)?;
                }
            }
        }
        if commit {
            for &index in &plan.source {
                if !plan.destination.contains(&index) {
                    let node = nodes.get_mut(index).ok_or(Error::InvalidRoot)?;
                    node.root.used = node.root.used.sub(plan.charge)?;
                }
            }
        }
        // Convert the source hold into direct usage at exactly one end.
        let credited = if commit {
            &plan.destination
        } else {
            &plan.source
        };
        if let Some(&index) = credited.first() {
            let node = nodes.get_mut(index).ok_or(Error::InvalidRoot)?;
            node.available = node.available.add(plan.charge)?;
        }
        self.pending.swap_remove(slot);
        self.nodes = nodes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use QuotaResource::{Message, Storage};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const ZERO: Usage = usage(0, 0);
    const ONE: Usage = usage(1, 1);

    const fn usage(storage: u64, messages: u64) -> Usage {
        Usage { storage, messages }
    }

    fn folder(tag_id: i64) -> Folder {
        Folder {
            tenant_id: SCOPE.tenant_id,
            key: FolderKey {
                user_id: SCOPE.user_id,
                mailbox_id: SCOPE.mailbox_id,
                tag_id,
            },
        }
    }

    fn binding(tag_id: i64, root: &str, role: Role) -> Binding<'_> {
        Binding {
            folder: folder(tag_id),
            root,
            role,
        }
    }

    fn root<'a>(name: &'a str, parent: Option<&'a str>, used: Usage) -> Root<'a> {
        Root {
            scope: SCOPE,
            name,
            parent,
            used,
            storage_limit: None,
            message_limit: None,
        }
    }

    #[test]
    fn append_checks_all_ancestors_and_pending_usage_before_publishing() -> Result<(), Error> {
        let roots = [
            root("leaf", Some("middle"), ZERO),
            Root {
                storage_limit: Some(3),
                ..root("", None, ONE)
            },
            Root {
                message_limit: Some(2),
                ..root("middle", Some(""), ZERO)
            },
        ];
        let mut guard = Guard::new(SCOPE, &roots, &[binding(1, "leaf", Role::Ordinary)])?;
        let first = guard.reserve_append(folder(1), 1025)?;
        assert_eq!(
            guard.reserve_append(folder(1), 1).err(),
            Some(Error::OverQuota(Storage))
        );
        for name in ["leaf", "middle"] {
            assert_eq!(guard.usage(SCOPE, name)?, (ZERO, usage(2, 1)));
        }
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, usage(2, 1)));
        guard.rollback(&first)?;
        let a = guard.reserve_append(folder(1), 1)?;
        let b = guard.reserve_append(folder(1), 1024)?;
        guard.commit(&b)?;
        assert_eq!(
            guard.reserve_append(folder(1), 1).err(),
            Some(Error::OverQuota(Message))
        );
        guard.rollback(&a)?;
        assert_eq!(guard.usage(SCOPE, "")?, (usage(2, 2), ZERO));
        assert_eq!(guard.usage(SCOPE, "leaf")?, (ONE, ZERO));
        Ok(())
    }

    #[test]
    fn move_holds_source_until_settlement_and_counts_shared_root_once() -> Result<(), Error> {
        let roots = [
            Root {
                storage_limit: Some(1),
                ..root("", None, ONE)
            },
            Root {
                message_limit: Some(1),
                ..root("a", Some(""), ONE)
            },
            root("b", Some(""), ZERO),
        ];
        let bindings = [
            binding(1, "a", Role::Ordinary),
            binding(2, "b", Role::Ordinary),
            binding(3, "", Role::Ordinary),
        ];
        let mut guard = Guard::new(SCOPE, &roots, &bindings)?;
        let reserve = |g: &mut Guard<'_>| g.reserve_move(folder(1), folder(2), ONE);
        let first = reserve(&mut guard)?;
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
        assert_eq!(guard.usage(SCOPE, "a")?, (ONE, ZERO));
        assert_eq!(guard.usage(SCOPE, "b")?, (ZERO, ONE));
        assert_eq!(reserve(&mut guard).err(), Some(Error::Underflow));
        // Neither pending arrivals nor a child's usage are direct source funds.
        for tag in [2, 3] {
            assert_eq!(
                guard.reserve_move(folder(tag), folder(1), ONE).err(),
                Some(Error::Underflow)
            );
        }
        assert_eq!(
            guard.reserve_append(folder(1), 1).err(),
            Some(Error::OverQuota(Message))
        );
        guard.rollback(&first)?;
        let second = reserve(&mut guard)?;
        guard.commit(&second)?;
        assert_eq!(guard.usage(SCOPE, "a")?, (ZERO, ZERO));
        assert_eq!(guard.usage(SCOPE, "b")?, (ONE, ZERO));
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
        let to_parent = guard.reserve_move(folder(2), folder(3), ONE)?;
        guard.commit(&to_parent)?;
        let from_parent = guard.reserve_move(folder(3), folder(1), ONE)?;
        guard.commit(&from_parent)?;
        assert_eq!(guard.usage(SCOPE, "a")?, (ONE, ZERO));
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
        Ok(())
    }

    #[test]
    fn only_trusted_deletion_moves_escape_an_exceeded_shared_limit() -> Result<(), Error> {
        for role in [Role::Trash, Role::DeletedItems] {
            let roots = [
                Root {
                    message_limit: Some(0),
                    ..root("", None, ONE)
                },
                root("Trash", Some(""), ZERO),
                Root {
                    storage_limit: Some(0),
                    ..root("other", Some(""), ZERO)
                },
            ];
            let bindings = [
                binding(1, "", Role::Ordinary),
                binding(2, "Trash", Role::Ordinary),
                binding(3, "Trash", role),
                binding(4, "other", role),
            ];
            let mut guard = Guard::new(SCOPE, &roots, &bindings)?;
            assert_eq!(
                guard.reserve_move(folder(1), folder(2), ONE).err(),
                Some(Error::OverQuota(Message))
            );
            assert_eq!(
                guard.reserve_append(folder(3), 1).err(),
                Some(Error::OverQuota(Message))
            );
            assert_eq!(
                guard.reserve_move(folder(1), folder(4), ONE).err(),
                Some(Error::OverQuota(Storage))
            );
            let token = guard.reserve_move(folder(1), folder(3), ONE)?;
            guard.commit(&token)?;
            assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
            assert_eq!(guard.usage(SCOPE, "Trash")?, (ONE, ZERO));
        }
        Ok(())
    }

    #[test]
    fn move_between_disjoint_paths_releases_only_after_commit() -> Result<(), Error> {
        let amount = usage(7, 2);
        let roots = [
            Root {
                storage_limit: Some(6),
                ..root("old", None, amount)
            },
            root("source", Some("old"), amount),
            Root {
                message_limit: Some(2),
                ..root("new", None, ZERO)
            },
            root("target", Some("new"), ZERO),
        ];
        let bindings = [
            binding(1, "source", Role::Ordinary),
            binding(2, "target", Role::Ordinary),
        ];
        let mut guard = Guard::new(SCOPE, &roots, &bindings)?;
        let token = guard.reserve_move(folder(1), folder(2), amount)?;
        assert_eq!(
            guard.reserve_append(folder(1), 1).err(),
            Some(Error::OverQuota(Storage))
        );
        assert_eq!(
            guard.reserve_append(folder(2), 1).err(),
            Some(Error::OverQuota(Message))
        );
        guard.commit(&token)?;
        for name in ["source", "old"] {
            assert_eq!(guard.usage(SCOPE, name)?, (ZERO, ZERO));
        }
        for name in ["target", "new"] {
            assert_eq!(guard.usage(SCOPE, name)?, (amount, ZERO));
        }
        Ok(())
    }

    #[test]
    fn identical_reservations_cannot_be_replayed_or_transferred() -> Result<(), Error> {
        let make = || {
            Guard::new(
                SCOPE,
                &[root("", None, ZERO)],
                &[binding(1, "", Role::Ordinary)],
            )
        };
        let mut a = make()?;
        let mut b = make()?;
        let first = a.reserve_append(folder(1), 1)?;
        let foreign = b.reserve_append(folder(1), 1)?;
        a.rollback(&first)?;
        let next = a.reserve_append(folder(1), 1)?;
        for stale in [&first, &foreign] {
            assert_eq!(a.commit(stale), Err(Error::UnknownReservation));
            assert_eq!(a.rollback(stale), Err(Error::UnknownReservation));
        }
        assert_eq!(a.usage(SCOPE, "")?, (ZERO, ONE));
        a.commit(&next)?;
        assert_eq!(a.commit(&next), Err(Error::UnknownReservation));
        assert_eq!(a.rollback(&next), Err(Error::UnknownReservation));
        assert_eq!(a.usage(SCOPE, "")?, (ONE, ZERO));
        b.rollback(&foreign)
    }

    #[test]
    fn scope_checks_cover_roots_bindings_both_endpoints_and_reads() -> Result<(), Error> {
        let roots = [root("", None, ONE)];
        let bindings = [binding(1, "", Role::Ordinary), binding(2, "", Role::Trash)];
        let mut guard = Guard::new(SCOPE, &roots, &bindings)?;
        let foreign = Scope {
            tenant_id: 9,
            ..SCOPE
        };
        assert_eq!(
            Guard::new(foreign, &roots, &bindings).err(),
            Some(Error::InvalidScope)
        );
        assert_eq!(guard.usage(foreign, ""), Err(Error::InvalidScope));
        let key = folder(2).key;
        for bad in [
            Folder {
                tenant_id: 9,
                ..folder(2)
            },
            Folder {
                key: FolderKey { user_id: 9, ..key },
                ..folder(2)
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 9,
                    ..key
                },
                ..folder(2)
            },
            folder(0),
        ] {
            let binding = Binding {
                folder: bad,
                ..bindings[1]
            };
            assert_eq!(
                Guard::new(SCOPE, &roots, &[binding]).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                guard.reserve_append(bad, 1).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                guard.reserve_move(folder(1), bad, ONE).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                guard.reserve_move(bad, folder(1), ONE).err(),
                Some(Error::InvalidScope)
            );
        }
        assert_eq!(
            guard.reserve_append(folder(3), 1).err(),
            Some(Error::InvalidBinding)
        );
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_or_inconsistent_snapshots() {
        let base = root("", None, ONE);
        let target = binding(1, "", Role::Ordinary);
        let check = |roots: &[Root<'_>]| Guard::new(SCOPE, roots, &[target]).err();
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        for invalid in [
            base,
            root("x", Some("missing"), ZERO),
            root("x", Some("x"), ZERO),
            root("x\r\n", None, ZERO),
            root(&long, None, ZERO),
        ] {
            assert_eq!(check(&[base, invalid]), Some(Error::InvalidRoot));
        }
        let a = root("a", Some("b"), ZERO);
        let b = root("b", Some("a"), ZERO);
        assert_eq!(check(&[base, a, b]), Some(Error::InvalidRoot));
        assert_eq!(
            check(&[base, root("a", Some(""), ONE), root("b", Some(""), ONE)]),
            Some(Error::Underflow)
        );
        assert_eq!(check(&[]), Some(Error::InvalidRoot));
        assert_eq!(check(&[base; MAX_ROOTS + 1]), Some(Error::InvalidRoot));
        for invalid in [
            target,
            binding(1, "", Role::Trash),
            binding(2, "missing", Role::Ordinary),
        ] {
            assert_eq!(
                Guard::new(SCOPE, &[base], &[target, invalid]).err(),
                Some(Error::InvalidBinding)
            );
        }
    }

    #[test]
    fn depth_counts_nodes_and_never_truncates_an_ancestor() {
        let names: Vec<_> = (0..=MAX_DEPTH).map(|n| n.to_string()).collect();
        let mut roots = Vec::new();
        let mut parent = None;
        for name in &names {
            roots.push(root(name, parent, ZERO));
            parent = Some(name.as_str());
        }
        let bindings = [binding(1, "0", Role::Ordinary)];
        assert_eq!(
            Guard::new(SCOPE, &roots, &bindings).err(),
            Some(Error::TooDeep)
        );
        roots.pop();
        assert!(Guard::new(SCOPE, &roots, &bindings).is_ok());
    }

    #[test]
    fn invalid_charges_and_overflow_never_leak_partial_holds() -> Result<(), Error> {
        let bindings = [
            binding(1, "a", Role::Ordinary),
            binding(2, "b", Role::Trash),
            binding(3, "a", Role::Ordinary),
        ];
        for full in [usage(u64::MAX, 1), usage(1, u64::MAX)] {
            let roots = [
                root("a", None, ONE),
                root("b", Some(""), ZERO),
                root("", None, full),
            ];
            let mut guard = Guard::new(SCOPE, &roots, &bindings)?;
            for bytes in [0, MAX_LITERAL_BYTES + 1] {
                assert_eq!(
                    guard.reserve_append(folder(2), bytes).err(),
                    Some(Error::InvalidCharge)
                );
            }
            for amount in [
                ZERO,
                usage(0, 1),
                usage(1, 0),
                usage(1, MAX_MOVE_MESSAGES + 1),
            ] {
                assert_eq!(
                    guard.reserve_move(folder(1), folder(2), amount).err(),
                    Some(Error::InvalidCharge)
                );
            }
            for amount in [usage(2, 1), usage(1, 2)] {
                assert_eq!(
                    guard.reserve_move(folder(1), folder(2), amount).err(),
                    Some(Error::Underflow)
                );
            }
            assert_eq!(
                guard.reserve_move(folder(1), folder(2), ONE).err(),
                Some(Error::Overflow)
            );
            let retry = guard.reserve_move(folder(1), folder(3), ONE)?;
            guard.rollback(&retry)?;
            assert_eq!(guard.usage(SCOPE, "b")?, (ZERO, ZERO));
            assert_eq!(guard.usage(SCOPE, "")?, (full, ZERO));
        }
        Ok(())
    }

    #[test]
    fn late_settlement_failure_preserves_leaf_and_live_reservation() -> Result<(), Error> {
        let roots = [root("leaf", Some(""), ZERO), root("", None, ZERO)];
        let mut guard = Guard::new(SCOPE, &roots, &[binding(1, "leaf", Role::Ordinary)])?;
        let token = guard.reserve_append(folder(1), 1)?;
        // Simulate an inconsistent ancestor after the leaf has been staged.
        guard.nodes[1].reserved = ZERO;
        assert_eq!(guard.rollback(&token), Err(Error::Underflow));
        assert_eq!(guard.usage(SCOPE, "leaf")?, (ZERO, ONE));
        guard.nodes[1].reserved = ONE;
        guard.nodes[1].root.used.storage = u64::MAX;
        assert_eq!(guard.commit(&token), Err(Error::Overflow));
        assert_eq!(guard.usage(SCOPE, "leaf")?, (ZERO, ONE));
        guard.nodes[1].root.used = ZERO;
        guard.commit(&token)?;
        assert_eq!(guard.usage(SCOPE, "leaf")?, (ONE, ZERO));
        assert_eq!(guard.usage(SCOPE, "")?, (ONE, ZERO));
        Ok(())
    }

    #[test]
    fn pending_capacity_is_reusable_after_rollback() -> Result<(), Error> {
        let mut guard = Guard::new(
            SCOPE,
            &[root("", None, ZERO)],
            &[binding(1, "", Role::Ordinary)],
        )?;
        let first = guard.reserve_append(folder(1), 1)?;
        let mut pending = Vec::new();
        for _ in 1..MAX_PENDING {
            pending.push(guard.reserve_append(folder(1), 1)?);
        }
        assert_eq!(
            guard.reserve_append(folder(1), 1).err(),
            Some(Error::Capacity)
        );
        guard.rollback(&first)?;
        let last = guard.reserve_append(folder(1), MAX_LITERAL_BYTES)?;
        guard.rollback(&last)?;
        for token in pending {
            guard.rollback(&token)?;
        }
        assert_eq!(guard.usage(SCOPE, "")?, (ZERO, ZERO));
        Ok(())
    }
}
