//! RFC 6851 MOVE and COPY admission, including UID commands. Keep one Guard
//! per authenticated session generation and one TenantBudget across its users.
//! Serialize revocation with planning and commit. Supply current ACLs, quota
//! (including reservations), selection and rows from the same locked snapshot.
//! If it changes, discard the batch and recheck before writing. No database
//! changes or protocol responses are made here.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
pub use crate::move_batch_guard::{Source, Target, MAX_MOVE_UIDS as MAX_MESSAGES, MAX_RANGES};
pub use crate::multiappend_batch_plan::MAX_BATCH_BYTES;
pub use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub const MAX_TENANT_MESSAGES: usize = 4 * MAX_MESSAGES;
pub const MAX_TENANT_BYTES: u64 = 4 * MAX_BATCH_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub session_id: u64,
    pub generation: u64,
}

/// Fresh host evidence, never request fields. Expiry is exclusive.
#[derive(Clone, Copy)]
pub struct Actor {
    pub binding: Binding,
    pub revoked: bool,
    pub active: bool,
    pub guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Copy,
    Move,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Addressing {
    Sequence,
    Uid,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub selected: Folder,
    pub destination: Folder,
    pub operation: Operation,
    pub addressing: Addressing,
    pub set: &'a str,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_messages: usize,
    pub max_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub actor: Actor,
    pub source: Source<'a>,
    pub target: Target<'a>,
    /// Include deleted but unexpunged rows in both high water marks.
    pub exists: u32,
    pub highest_uid: u32,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Message {
    pub folder: Folder,
    pub sequence: u32,
    pub uid: u32,
    pub bytes: u64,
    pub deleted: bool,
    pub legal_hold: bool,
}

/// Fixed categories only. Never include either folder, the set or session data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    InvalidSet,
    MessageLimit,
    ByteLimit,
    TenantLimit,
    OverQuota,
    LegalHold,
    InvalidSnapshot,
    Unavailable,
    Overflow,
    UnexpectedEffects,
}

#[derive(Default)]
struct Usage {
    messages: usize,
    bytes: u64,
}

/// One fixed-size bucket per trusted tenant. Successful batches hold their
/// in-flight charge through commit or rollback. No lock spans a lookup.
pub struct TenantBudget {
    tenant_id: i64,
    max_messages: usize,
    max_bytes: u64,
    active: Mutex<Usage>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, max_messages: usize, max_bytes: u64) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_TENANT_MESSAGES).contains(&max_messages)
            || !(1..=MAX_TENANT_BYTES).contains(&max_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            max_messages,
            max_bytes,
            active: Mutex::default(),
        })
    }

    fn reserve(&self, count: usize, bytes: u64) -> Result<(), Error> {
        let mut active = self.active.lock().map_err(|_| Error::Unavailable)?;
        let messages = active.messages.checked_add(count).ok_or(Error::Overflow)?;
        let bytes = active.bytes.checked_add(bytes).ok_or(Error::Overflow)?;
        if messages > self.max_messages || bytes > self.max_bytes {
            return Err(Error::TenantLimit);
        }
        *active = Usage { messages, bytes };
        Ok(())
    }
}

pub struct Guard<'a> {
    binding: Binding,
    tenant: &'a TenantBudget,
    revoked: AtomicBool,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, tenant: &'a TenantBudget) -> Result<Self, Error> {
        if binding.tenant_id != tenant.tenant_id
            || binding.user_id <= 0
            || binding.session_id == 0
            || binding.generation == 0
        {
            return Err(Error::AccessDenied);
        }
        Ok(Self {
            binding,
            tenant,
            revoked: AtomicBool::new(false),
        })
    }

    /// May also be called on a revocation notification without a command,
    /// clock, policy or mailbox snapshot. A foreign event cannot poison us.
    pub fn revoke(&self, binding: Binding) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::AccessDenied);
        }
        self.revoked.store(true, Ordering::Release);
        Ok(())
    }

    fn check_revocation(&self) -> Result<(), Error> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    fn require_direct_user(&self, actor: Actor, now: i64) -> Result<(), Error> {
        if actor.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        self.check_revocation()?;
        if actor.revoked {
            self.revoke(actor.binding)?;
            return Err(Error::Revoked);
        }
        if !actor.active || actor.guest || actor.impersonated || actor.agent {
            return Err(Error::AccessDenied);
        }
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if now >= actor.expires_at {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }

    /// Resolve the sorted unique numbers once, only after authorization and
    /// whole-set validation. Return all matches in order (including deleted
    /// rows), or None on any lookup failure or truncation. Only UID commands
    /// may have missing numbers.
    pub fn plan<'rows>(
        &self,
        now: i64,
        request: Request<'_>,
        snapshot: Snapshot<'_>,
        resolve: impl FnOnce(Folder, Addressing, &[u32]) -> Option<&'rows [Message]>,
    ) -> Result<Batch<'_>, Error> {
        self.require_direct_user(snapshot.actor, now)?;
        snapshot.authorize(request)?;
        let policy = snapshot.policy;
        if !(1..=MAX_MESSAGES).contains(&policy.max_messages)
            || !(1..=MAX_BATCH_BYTES).contains(&policy.max_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let highest = match request.addressing {
            Addressing::Sequence => snapshot.exists,
            Addressing::Uid => snapshot.highest_uid,
        };
        let numbers = parse_set(
            request.set,
            request.addressing,
            highest,
            policy.max_messages,
        )?;
        let rows: &[Message] = if snapshot.exists == 0 {
            &[]
        } else {
            self.check_revocation()?;
            resolve(request.selected, request.addressing, &numbers).ok_or(Error::Unavailable)?
        };
        self.check_revocation()?;
        let (uids, bytes) = snapshot.check_rows(request, &numbers, rows)?;
        let projected_bytes = snapshot
            .target
            .used_bytes
            .checked_add(bytes)
            .ok_or(Error::Overflow)?;
        if projected_bytes > snapshot.target.limit_bytes {
            return Err(Error::OverQuota);
        }
        self.check_revocation()?;
        self.tenant.reserve(uids.len(), bytes)?;
        Ok(Batch {
            guard: self,
            operation: request.operation,
            source: request.selected,
            target: request.destination,
            uids,
            bytes,
            projected_bytes,
        })
    }
}

impl Snapshot<'_> {
    fn authorize(self, request: Request<'_>) -> Result<(), Error> {
        let binding = self.actor.binding;
        let in_scope = |folder: Folder| {
            folder.tenant_id == binding.tenant_id
                && folder.key.user_id == binding.user_id
                && folder.key.mailbox_id > 0
                && folder.key.tag_id > 0
        };
        let source = self.source;
        let target = self.target;
        let moving = request.operation == Operation::Move;
        if source.folder != request.selected
            || target.folder != request.destination
            || !in_scope(source.folder)
            || !in_scope(target.folder)
            || source.folder == target.folder
            || !source.rights.allows(Permission::Read)
            || !target.rights.allows(Permission::Insert)
            || (moving
                && (!source.rights.allows(Permission::SetDeleted)
                    || !source.rights.allows(Permission::Expunge)))
        {
            return Err(Error::AccessDenied);
        }
        // MOVE removes source membership even when the destination retains
        // a copy. Never infer a hold exemption from a tag or quota root.
        if moving && source.legal_hold {
            return Err(Error::LegalHold);
        }
        if target.read_only
            || source.locked
            || target.locked
            || (moving && source.read_only)
        {
            return Err(Error::AccessDenied);
        }
        if target.used_bytes > target.limit_bytes {
            return Err(Error::OverQuota);
        }
        if self.exists > self.highest_uid || (self.exists == 0) != (self.highest_uid == 0) {
            return Err(Error::InvalidSnapshot);
        }
        Ok(())
    }

    fn check_rows(
        self,
        request: Request<'_>,
        numbers: &[u32],
        rows: &[Message],
    ) -> Result<(Vec<u32>, u64), Error> {
        if rows.len() > numbers.len()
            || (request.addressing == Addressing::Sequence && rows.len() != numbers.len())
        {
            return Err(Error::InvalidSnapshot);
        }
        let mut uids = Vec::new();
        uids.try_reserve_exact(rows.len())
            .map_err(|_| Error::Unavailable)?;
        let mut bytes = 0_u64;
        let (mut sequence, mut uid) = (0, 0);
        let mut requested = numbers.iter().copied();
        for row in rows {
            if row.folder != request.selected
                || row.uid <= uid
                || row.sequence <= sequence
                || row.sequence > self.exists
                || row.uid > self.highest_uid
                || row.uid.abs_diff(uid) < row.sequence.abs_diff(sequence)
                || self.highest_uid.abs_diff(row.uid) < self.exists.abs_diff(row.sequence)
                || (row.sequence == self.exists) != (row.uid == self.highest_uid)
                || row.bytes == 0
            {
                return Err(Error::InvalidSnapshot);
            }
            (sequence, uid) = (row.sequence, row.uid);
            let key = match request.addressing {
                Addressing::Sequence => sequence,
                Addressing::Uid => uid,
            };
            if requested.find(|&n| n >= key) != Some(key) {
                return Err(Error::InvalidSnapshot);
            }
            if row.deleted {
                continue;
            }
            if request.operation == Operation::Move && row.legal_hold {
                return Err(Error::LegalHold);
            }
            bytes = bytes.checked_add(row.bytes).ok_or(Error::Overflow)?;
            if bytes > self.policy.max_bytes {
                return Err(Error::ByteLimit);
            }
            uids.push(uid);
        }
        if self.exists != 0
            && request.addressing == Addressing::Uid
            && numbers.binary_search(&self.highest_uid).is_ok()
            && uid != self.highest_uid
        {
            return Err(Error::InvalidSnapshot);
        }
        Ok((uids, bytes))
    }
}

fn endpoint(token: &str, addressing: Addressing, highest: u32) -> Result<u32, Error> {
    // For an empty UID selection zero is only a sentinel for width
    // accounting. There is no lookup and no UID zero can be returned.
    if token == "*" && (highest != 0 || addressing == Addressing::Uid) {
        return Ok(highest);
    }
    if token.len() > 10 || token.starts_with('0') || !token.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::InvalidSet);
    }
    let value = token.parse::<u32>().map_err(|_| Error::InvalidSet)?;
    if addressing == Addressing::Sequence && value > highest {
        return Err(Error::InvalidSet);
    }
    Ok(value)
}

fn parse_set(
    set: &str,
    addressing: Addressing,
    highest: u32,
    limit: usize,
) -> Result<Vec<u32>, Error> {
    if set.len() > MAX_LINE {
        return Err(Error::MessageLimit);
    }
    let mut numbers = Vec::new();
    for (index, part) in set.split(',').enumerate() {
        if index >= MAX_RANGES {
            return Err(Error::MessageLimit);
        }
        let (left, right) = part.split_once(':').unwrap_or((part, part));
        let a = endpoint(left, addressing, highest)?;
        let b = endpoint(right, addressing, highest)?;
        // Bound expansion before allocating. Reversed ranges, overlaps,
        // repeated numbers and holes in UID space all cost their full width.
        let width = a
            .abs_diff(b)
            .checked_add(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::Overflow)?;
        if numbers.len().checked_add(width).ok_or(Error::Overflow)? > limit {
            return Err(Error::MessageLimit);
        }
        numbers.try_reserve(width).map_err(|_| Error::Unavailable)?;
        numbers.extend(a.min(b)..=a.max(b));
    }
    numbers.sort_unstable();
    numbers.dedup();
    Ok(numbers)
}

/// Use only these source UIDs. Validate the exact source-side effects of
/// both writes before commit, rolling back the entire command on mismatch.
#[must_use]
pub struct Batch<'a> {
    guard: &'a Guard<'a>,
    operation: Operation,
    source: Folder,
    target: Folder,
    uids: Vec<u32>,
    bytes: u64,
    projected_bytes: u64,
}

impl Batch<'_> {
    pub fn source_uids(&self) -> Result<&[u32], Error> {
        self.guard.check_revocation()?;
        Ok(&self.uids)
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn projected_bytes(&self) -> u64 {
        self.projected_bytes
    }

    /// Report every source removal, including hard deletes and implicit
    /// expunges. COPY never authorizes removal, even for unheld records.
    pub fn validate_effects(
        &self,
        source: Folder,
        target: Folder,
        copied: &[u32],
        removed: &[u32],
    ) -> Result<(), Error> {
        let expected = self.source_uids()?;
        let expected_removals = match self.operation {
            Operation::Move => expected,
            Operation::Copy => &[],
        };
        if self.source != source
            || self.target != target
            || copied != expected
            || removed != expected_removals
        {
            return Err(Error::UnexpectedEffects);
        }
        Ok(())
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if let Ok(mut usage) = self.guard.tenant.active.lock() {
            if let (Some(messages), Some(bytes)) = (
                usage.messages.checked_sub(self.uids.len()),
                usage.bytes.checked_sub(self.bytes),
            ) {
                *usage = Usage { messages, bytes };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole, EffectiveRights};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        user_id: 2,
        session_id: 3,
        generation: 4,
    };
    const FROM: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 5,
            tag_id: 6,
        },
    };
    const TO: Folder = Folder {
        key: FolderKey {
            mailbox_id: 7,
            ..FROM.key
        },
        ..FROM
    };
    const MOVE: Request<'static> = Request {
        selected: FROM,
        destination: TO,
        operation: Operation::Move,
        addressing: Addressing::Sequence,
        set: "*:1,2",
    };
    const COPY: Request<'static> = Request {
        operation: Operation::Copy,
        addressing: Addressing::Uid,
        set: "10:*,13",
        ..MOVE
    };
    const FIRST: Message = Message {
        folder: FROM,
        sequence: 1,
        uid: 10,
        bytes: 20,
        legal_hold: false,
        deleted: false,
    };
    const LAST: Message = Message {
        sequence: 2,
        uid: 13,
        bytes: 30,
        ..FIRST
    };
    const ROWS: &[Message] = &[FIRST, LAST];

    fn owner() -> EffectiveRights {
        evaluate(DelegateRole::Owner.grant(), "")
    }

    fn snapshot(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            actor: Actor {
                binding: BINDING,
                active: true,
                guest: false,
                impersonated: false,
                agent: false,
                revoked: false,
                expires_at: 10,
            },
            source: Source {
                folder: FROM,
                rights,
                read_only: false,
                legal_hold: false,
                locked: false,
            },
            target: Target {
                folder: TO,
                rights,
                read_only: false,
                locked: false,
                used_bytes: 50,
                limit_bytes: 100,
            },
            exists: 2,
            highest_uid: LAST.uid,
            policy: Policy {
                max_messages: 5,
                max_bytes: 50,
            },
        }
    }

    fn preflight_error(
        guard: &Guard<'_>,
        now: i64,
        request: Request<'_>,
        snapshot: Snapshot<'_>,
        error: Error,
    ) {
        let result = guard.plan(now, request, snapshot, |_, _, _| {
            panic!("unexpected lookup")
        });
        assert_eq!(result.err(), Some(error));
    }

    #[test]
    fn revocation_interrupts_lookup_and_invalidates_outstanding_batches() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        let live = guard.plan(1, MOVE, state, |_, _, _| Some(ROWS))?;
        let interrupted = guard.plan(1, COPY, state, |_, _, _| {
            assert_eq!(guard.revoke(BINDING), Ok(()));
            Some(ROWS)
        });
        assert_eq!(interrupted.err(), Some(Error::Revoked));
        assert_eq!(live.source_uids(), Err(Error::Revoked));
        assert_eq!(
            live.validate_effects(FROM, TO, &[10, 13], &[10, 13]),
            Err(Error::Revoked)
        );
        Ok(())
    }

    #[test]
    fn foreign_revocations_neither_authorize_nor_poison_the_session() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                session_id: 9,
                ..BINDING
            },
            Binding {
                generation: 9,
                ..BINDING
            },
        ] {
            assert_eq!(guard.revoke(binding), Err(Error::AccessDenied));
            for revoked in [true, false] {
                let actor = Actor {
                    binding,
                    revoked,
                    ..state.actor
                };
                preflight_error(
                    &guard,
                    1,
                    MOVE,
                    Snapshot { actor, ..state },
                    Error::AccessDenied,
                );
            }
        }
        drop(guard.plan(0, MOVE, state, |_, _, _| Some(ROWS))?);
        guard.revoke(BINDING)?;
        preflight_error(&guard, -1, COPY, state, Error::Revoked);
        Ok(())
    }

    #[test]
    fn matching_revocation_wins_even_on_invalid_clock_expiry_policy_and_acl() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let rights = owner();
        let valid = snapshot(&rights);
        for now in [-1, 10, i64::MAX] {
            let guard = Guard::new(BINDING, &budget)?;
            let mut state = valid;
            state.actor.revoked = true;
            state.actor.active = false;
            state.actor.guest = true;
            state.target.read_only = true;
            state.policy.max_messages = 0;
            preflight_error(&guard, now, MOVE, state, Error::Revoked);
            state.actor.revoked = false;
            preflight_error(&guard, -1, MOVE, state, Error::Revoked);
            preflight_error(&guard, 1, COPY, valid, Error::Revoked);
        }
        Ok(())
    }

    #[test]
    fn invalid_bindings_clock_and_ineligible_actors_never_resolve() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(binding, &budget).err(),
                Some(Error::AccessDenied)
            );
        }
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        let actor = state.actor;
        preflight_error(&guard, -1, MOVE, state, Error::InvalidTime);
        preflight_error(&guard, actor.expires_at, COPY, state, Error::AccessDenied);
        for actor in [
            Actor {
                active: false,
                ..actor
            },
            Actor {
                impersonated: true,
                ..actor
            },
            Actor {
                agent: true,
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
        ] {
            preflight_error(
                &guard,
                0,
                COPY,
                Snapshot { actor, ..state },
                Error::AccessDenied,
            );
        }
        Ok(())
    }

    #[test]
    fn bind_both_acls_to_exact_folders_and_authenticated_recipient() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        for request in [MOVE, COPY] {
            for folder in [
                Folder {
                    tenant_id: 9,
                    ..FROM
                },
                Folder {
                    key: FolderKey {
                        user_id: 9,
                        ..FROM.key
                    },
                    ..FROM
                },
                Folder {
                    key: FolderKey {
                        mailbox_id: 0,
                        ..FROM.key
                    },
                    ..FROM
                },
                Folder {
                    key: FolderKey {
                        tag_id: -1,
                        ..FROM.key
                    },
                    ..FROM
                },
            ] {
                let mut bad = state;
                bad.source.folder = folder;
                preflight_error(
                    &guard,
                    1,
                    Request {
                        selected: folder,
                        ..request
                    },
                    bad,
                    Error::AccessDenied,
                );
                bad = state;
                bad.target.folder = folder;
                preflight_error(
                    &guard,
                    1,
                    Request {
                        destination: folder,
                        ..request
                    },
                    bad,
                    Error::AccessDenied,
                );
            }
            for changed in [
                Request {
                    selected: TO,
                    ..request
                },
                Request {
                    destination: FROM,
                    ..request
                },
            ] {
                preflight_error(&guard, 1, changed, state, Error::AccessDenied);
            }
            for (negative, source) in [("-r", true), ("-i", false)] {
                let limited = evaluate(DelegateRole::Owner.grant(), negative);
                let mut bad = state;
                if source {
                    bad.source.rights = &limited;
                } else {
                    bad.target.rights = &limited;
                }
                preflight_error(&guard, 1, request, bad, Error::AccessDenied);
            }
            let mut bad = state;
            bad.target.read_only = true;
            preflight_error(&guard, 1, request, bad, Error::AccessDenied);
        }
        for negative in ["-t", "-e"] {
            let limited = evaluate(DelegateRole::Owner.grant(), negative);
            let mut bad = state;
            bad.source.rights = &limited;
            preflight_error(&guard, 1, MOVE, bad, Error::AccessDenied);
        }
        Ok(())
    }

    #[test]
    fn move_charges_once_and_requires_exact_removals_across_mailboxes() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let plan = guard.plan(1, MOVE, snapshot(&rights), |folder, mode, keys| {
            assert_eq!(folder, FROM);
            assert!(mode == Addressing::Sequence);
            assert_eq!(keys, &[1, 2]);
            Some(ROWS)
        })?;
        assert_eq!(plan.source_uids()?, &[10, 13]);
        assert_eq!((plan.total_bytes(), plan.projected_bytes()), (50, 100));
        plan.validate_effects(FROM, TO, &[10, 13], &[10, 13])?;
        for removed in [&[10][..], &[13, 10], &[10, 13, 14]] {
            assert_eq!(
                plan.validate_effects(FROM, TO, &[10, 13], removed),
                Err(Error::UnexpectedEffects)
            );
        }
        Ok(())
    }

    #[test]
    fn folder_and_row_holds_block_move_and_any_copy_removal() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let read = evaluate(Grant::Active(&[Permission::Read]), "");
        let insert = evaluate(Grant::Active(&[Permission::Insert]), "");
        let mut state = snapshot(&rights);
        let held = [
            FIRST,
            Message {
                legal_hold: true,
                ..LAST
            },
        ];
        assert_eq!(
            guard.plan(1, MOVE, state, |_, _, _| Some(&held)).err(),
            Some(Error::LegalHold)
        );
        state.source.legal_hold = true;
        preflight_error(&guard, 1, MOVE, state, Error::LegalHold);
        state.source.read_only = true;
        state.source.rights = &read;
        state.target.rights = &insert;
        let plan = guard.plan(1, COPY, state, |_, mode, keys| {
            assert!(mode == Addressing::Uid);
            assert_eq!(keys, &[10, 11, 12, 13]);
            Some(&held)
        })?;
        plan.validate_effects(FROM, TO, &[10, 13], &[])?;
        assert_eq!(
            plan.validate_effects(FROM, TO, &[10, 13], &[13]),
            Err(Error::UnexpectedEffects)
        );
        Ok(())
    }

    #[test]
    fn reject_malformed_or_oversized_sets_before_lookup() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        for set in [
            "",
            "0",
            "01",
            "+1",
            "1:",
            "1::2",
            "1,",
            ",1",
            "1,,2",
            " 1",
            "1\r\n",
            "4294967296",
            "1\u{85}",
            "1\u{202e}",
            "1\u{115f}",
            "1\u{1160}",
            "1\u{3164}",
            "1\u{ffa0}",
            "1\u{fe00}",
            "1\u{e0100}",
            "1\u{e0fff}",
        ] {
            preflight_error(&guard, 1, Request { set, ..COPY }, state, Error::InvalidSet);
        }
        preflight_error(
            &guard,
            1,
            Request { set: "3", ..MOVE },
            state,
            Error::InvalidSet,
        );
        for set in [
            "1:4294967295",
            "4294967295:1",
            "1:3,3:1",
            "1,1,1,1,1,1",
            "1:6",
            &"1".repeat(MAX_LINE + 1),
        ] {
            preflight_error(
                &guard,
                1,
                Request { set, ..COPY },
                state,
                Error::MessageLimit,
            );
        }
        let ranges = "1,".repeat(MAX_RANGES) + "1";
        assert_eq!(
            parse_set(&ranges, Addressing::Uid, 1, MAX_MESSAGES),
            Err(Error::MessageLimit)
        );
        assert_eq!(
            parse_set("4294967295", Addressing::Uid, u32::MAX, 1)?,
            [u32::MAX]
        );
        Ok(())
    }

    #[test]
    fn empty_uid_selection_and_deleted_rows_do_not_charge_quota() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let mut state = snapshot(&rights);
        let rows = [
            Message {
                deleted: true,
                legal_hold: true,
                ..FIRST
            },
            LAST,
        ];
        let plan = guard.plan(1, MOVE, state, |_, _, _| Some(&rows))?;
        assert_eq!(plan.source_uids()?, &[13]);
        assert_eq!(plan.total_bytes(), 30);
        state.exists = 0;
        state.highest_uid = 0;
        preflight_error(&guard, 1, MOVE, state, Error::InvalidSet);
        let request = Request {
            set: "1:*",
            operation: Operation::Move,
            ..COPY
        };
        let empty = guard.plan(1, request, state, |_, _, _| panic!("empty selection"))?;
        assert!(empty.source_uids()?.is_empty());
        assert_eq!(empty.projected_bytes(), 50);
        Ok(())
    }

    #[test]
    fn fail_closed_on_missing_duplicate_stale_or_foreign_results() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let state = snapshot(&rights);
        assert_eq!(
            guard.plan(1, MOVE, state, |_, _, _| None).err(),
            Some(Error::Unavailable)
        );
        for rows in [
            &[FIRST][..],
            &[FIRST, FIRST],
            &[LAST, FIRST],
            &[FIRST, LAST, LAST],
            &[
                Message {
                    folder: TO,
                    ..FIRST
                },
                LAST,
            ],
            &[Message { uid: 0, ..FIRST }, LAST],
            &[Message { bytes: 0, ..FIRST }, LAST],
            &[FIRST, Message { uid: 12, ..LAST }],
        ] {
            assert_eq!(
                guard.plan(1, MOVE, state, |_, _, _| Some(rows)).err(),
                Some(Error::InvalidSnapshot)
            );
        }
        let request = Request {
            set: "11:*",
            ..COPY
        };
        assert_eq!(
            guard.plan(1, request, state, |_, _, _| Some(ROWS)).err(),
            Some(Error::InvalidSnapshot)
        );
        assert_eq!(
            guard.plan(1, COPY, state, |_, _, _| Some(&[FIRST])).err(),
            Some(Error::InvalidSnapshot)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_is_never_clamped() -> Result<(), Error> {
        for (count, bytes) in [
            (0, 1),
            (1, 0),
            (MAX_TENANT_MESSAGES + 1, 1),
            (1, MAX_TENANT_BYTES + 1),
        ] {
            assert_eq!(
                TenantBudget::new(1, count, bytes).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let budget = TenantBudget::new(1, MAX_TENANT_MESSAGES, MAX_TENANT_BYTES)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let mut state = snapshot(&rights);
        for (max_messages, max_bytes) in [
            (0, 1),
            (1, 0),
            (MAX_MESSAGES + 1, 1),
            (1, MAX_BATCH_BYTES + 1),
        ] {
            state.policy = Policy {
                max_messages,
                max_bytes,
            };
            preflight_error(&guard, 1, MOVE, state, Error::InvalidPolicy);
        }
        Ok(())
    }

    #[test]
    fn aggregate_bytes_and_quota_fail_atomically_including_overflow() -> Result<(), Error> {
        let budget = TenantBudget::new(1, 2, 50)?;
        let guard = Guard::new(BINDING, &budget)?;
        let rights = owner();
        let mut state = snapshot(&rights);
        let overflow = [
            FIRST,
            Message {
                bytes: u64::MAX,
                ..LAST
            },
        ];
        assert_eq!(
            guard.plan(1, MOVE, state, |_, _, _| Some(&overflow)).err(),
            Some(Error::Overflow)
        );
        state.policy.max_bytes = 49;
        assert_eq!(
            guard.plan(1, COPY, state, |_, _, _| Some(ROWS)).err(),
            Some(Error::ByteLimit)
        );
        state.policy.max_bytes = 50;
        state.target.used_bytes = 51;
        assert_eq!(
            guard.plan(1, MOVE, state, |_, _, _| Some(ROWS)).err(),
            Some(Error::OverQuota)
        );
        state.target.used_bytes = 101;
        preflight_error(&guard, 1, MOVE, state, Error::OverQuota);
        state.target.used_bytes = u64::MAX - 49;
        state.target.limit_bytes = u64::MAX;
        assert_eq!(
            guard.plan(1, COPY, state, |_, _, _| Some(ROWS)).err(),
            Some(Error::Overflow)
        );
        state.target.used_bytes = u64::MAX - 50;
        let exact = guard.plan(1, MOVE, state, |_, _, _| Some(ROWS))?;
        assert_eq!(exact.projected_bytes(), u64::MAX);
        Ok(())
    }

    #[test]
    fn tenant_reservations_span_sessions_until_drop() -> Result<(), Error> {
        let rights = owner();
        let first = snapshot(&rights);
        let mut second = first;
        second.actor.binding.session_id = 11;
        for (count, bytes) in [(3, 100), (4, 99)] {
            let budget = TenantBudget::new(1, count, bytes)?;
            let a = Guard::new(BINDING, &budget)?;
            let b = Guard::new(second.actor.binding, &budget)?;
            let live = a.plan(1, MOVE, first, |_, _, _| Some(ROWS))?;
            assert_eq!(
                b.plan(1, COPY, second, |_, _, _| Some(ROWS)).err(),
                Some(Error::TenantLimit)
            );
            drop(live);
            drop(b.plan(1, COPY, second, |_, _, _| Some(ROWS))?);
        }
        Ok(())
    }
}
