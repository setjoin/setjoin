//! RFC 3501 EXPUNGE and RFC 4315 UID EXPUNGE on one writable selection.
//! Serialize observations and admission with the locked purge transaction.
//! Supply trusted lifecycle evidence, effective ACLs and a complete inventory.
//! Roll back on any failure, including a mismatch in actual removals. Only
//! publish replies after known commit. Map all denials to a generic refusal.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
pub use crate::expunge_batch_fence_guard::Binding;
use crate::expunge_batch_guard::MAX_BATCH_UIDS;
use crate::expunge_vanished_plan::{LiveMessage, UidRange, MAX_RANGES, MAX_ROWS};
pub use crate::imap_search_cost_budget_guard::{Authority, Terminal};
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_HISTORY: usize = 1024;
pub const REPLAY_SECONDS: i64 = 60;
type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Terminal(Terminal),
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidUidSet,
    LimitExceeded,
    InvalidInventory,
    LegalHold,
    RetentionLocked,
    InvalidDigest,
    UnconfirmedCopy,
    Replay,
    Capacity,
    UnexpectedRemoval,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_ranges: usize,
    /// Charge the full UID set including overlaps and holes. For plain
    /// EXPUNGE this limits the number of deleted messages.
    pub max_uids: usize,
    pub command_mask: u8,
    pub require_recoverable_copy: bool,
}

impl Policy {
    pub const EXPUNGE: u8 = 1;
    pub const UID_EXPUNGE: u8 = 2;
    pub const MAX: Self = Self {
        max_ranges: MAX_RANGES,
        max_uids: MAX_BATCH_UIDS,
        command_mask: Self::EXPUNGE | Self::UID_EXPUNGE,
        require_recoverable_copy: false,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_ranges).contains(&self.max_ranges)
            || !(1..=ceiling.max_uids).contains(&self.max_uids)
            || self.command_mask == 0
            || self.command_mask & !ceiling.command_mask != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            max_ranges: self.max_ranges.min(live.max_ranges),
            max_uids: self.max_uids.min(live.max_uids),
            command_mask: self.command_mask & live.command_mask,
            require_recoverable_copy: self.require_recoverable_copy
                || live.require_recoverable_copy,
        };
        next.validate(self)?;
        Ok(next)
    }
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Expunge,
    /// Explicit UID set. Resolve '*' under the selection lock and preserve
    /// original span order, endpoints and duplicates for charging.
    UidExpunge(&'a str),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// A unique server-issued command ID digest, stable across retries.
    pub command_digest: [u8; 32],
    pub command: Command<'a>,
}

/// Receipt from Recoverable Items for a durable or atomically staged copy.
/// The digest must come from the stored copy independently of the source.
#[derive(Clone, Copy)]
pub struct CopyReceipt {
    pub binding: Binding,
    pub uid: u32,
    pub command_digest: [u8; 32],
    pub content_digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Message {
    pub live: LiveMessage,
    pub legal_hold: bool,
    pub retention_locked: bool,
    pub content_digest: [u8; 32],
    pub recoverable: Option<CopyReceipt>,
}

/// Full selected folder in increasing UID order, with independently
/// observed EXISTS. Withhold the inventory if protection evidence is missing.
#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub exists: usize,
    pub messages: &'a [Message],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub eligible: bool,
    pub read_only: bool,
    pub grant: Grant<'a>,
    pub policy: Policy,
    pub inventory: Option<Inventory<'a>>,
}

fn require_direct_user(auth: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    let Authority { user, mailbox, .. } = auth;
    let folder = binding.folder;
    if user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().is_owner()
        || mailbox.require_mutate().is_err()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn authorize(auth: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    require_direct_user(auth, binding)?;
    let Some(admin) = auth.admin else {
        return Ok(());
    };
    if admin.actor() != auth.user.user()
        || admin.generation() != binding.generation
        || !admin.sod_enforced()
        || !admin.is_unconfined()
    {
        return Err(Denial::AccessDenied);
    }
    check_role(
        binding.folder.tenant_id,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.active_sod_classes(),
        admin.permissions(),
        |p| admin.global_any(&[p]) || admin.refused_for_scope(&[p]),
    )
}

fn check_role(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    classes: &BTreeSet<String>,
    permissions: &BTreeSet<String>,
    forbidden: impl Fn(&str) -> bool,
) -> Result<(), Denial> {
    if admin_scope != Some(tenant)
        || roles != 1
        || classes.len() != 1
        || permissions.is_empty()
        || permissions.len() > MAX_SCOPES
        || permissions.iter().any(|p| {
            p.len() > MAX_SCOPE_BYTES
                || p == "users.impersonate"
                || forbidden(p)
                || !permission_classes(p).iter().any(|c| classes.contains(*c))
        })
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

// The canonical PERM_CLASSES table is private. Keep the parity test below.
fn permission_classes(permission: &str) -> &'static [&'static str] {
    match permission {
        "users.read" | "exchange.assessment.read" => &["system", "security", "audit"],
        "compliance.read" => &["security", "audit"],
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "mail.offline_policy"
        | "reports.read"
        | "exchange.assessment.run"
        | "exchange.assessment.delete" => &["system"],
        "users.suspend"
        | "users.password_reset"
        | "roles.manage"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "scope_sets.manage"
        | "approvals.view"
        | "approvals.manage"
        | "sharing.read"
        | "sharing.manage"
        | "access.policy_read"
        | "access.policy_write"
        | "exchange.assessment.decide"
        | "exchange.assessment.publish" => &["security"],
        "audit.read"
        | "audit.export"
        | "mam.read"
        | "exchange.assessment.attest"
        | "exchange.assessment.audit" => &["audit"],
        _ => &[],
    }
}

struct Entry {
    command: Digest,
    expires: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Terminal>,
    last_now: i64,
    history: Vec<Entry>,
}

impl Guard {
    /// Membership UIDs are local to the tag and UIDVALIDITY. Keep this guard
    /// for the entire selection and discard it when the selection changes.
    pub fn new(
        auth: &Authority<'_>,
        selected: &Selection,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        let binding = Binding {
            folder: selected.folder(),
            generation: auth.user.generation(),
            uid_validity: selected.checkpoint().uid_validity,
        };
        authorize(auth, binding)?;
        if selected.is_read_only() {
            return Err(Denial::AccessDenied);
        }
        Self::bind_verified(binding, ceiling)
    }

    fn bind_verified(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        let folder = binding.folder;
        if folder.tenant_id <= 0
            || folder.key.mailbox_id <= 0
            || folder.key.user_id <= 0
            || folder.key.tag_id <= 0
            || binding.generation == Generation(0)
            || binding.uid_validity == 0
        {
            return Err(Denial::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            history: Vec::new(),
        })
    }

    /// Accept trusted lifecycle evidence even without usable principals or
    /// time. Selection-wide vetoes can only escalate. This grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        let reason = if live.legal_hold {
            Some(Terminal::LegalHold)
        } else if live.immutable {
            Some(Terminal::Immutable)
        } else if live.locked {
            Some(Terminal::Locked)
        } else if live.compromised {
            Some(Terminal::Compromised)
        } else if live.revoked || matches!(live.grant, Grant::Revoked) {
            Some(Terminal::Revoked)
        } else {
            live.disabled.then_some(Terminal::Disabled)
        };
        self.terminal = self.terminal.max(reason);
        self.terminal
            .map_or(Ok(()), |why| Err(Denial::Terminal(why)))
    }

    /// Use monotonic seconds. Successful admission consumes the command ID
    /// even if the caller subsequently rolls back.
    pub fn admit(
        &mut self,
        auth: &Authority<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Batch<'_>, Denial> {
        self.check(live, request, now, || authorize(auth, request.binding))
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Batch<'_>, Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::AccessDenied);
        };
        if !live.eligible
            || live.read_only
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
            || !rights.contains(&Permission::Expunge)
        {
            return Err(Denial::AccessDenied);
        }
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now.checked_add(REPLAY_SECONDS).ok_or(Denial::InvalidTime)?;

        // Valid tightening survives even a failed command. Nothing above
        // changes policy, time or replay state on invalid evidence.
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        self.history.retain(|e| e.expires > now);
        let command = digest(request.command_digest)?;
        if self.history.iter().any(|e| e.command == command) {
            return Err(Denial::Replay);
        }
        if self.history.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        let ranges = match request.command {
            Command::Expunge if floor.command_mask & Policy::EXPUNGE != 0 => None,
            Command::UidExpunge(set) if floor.command_mask & Policy::UID_EXPUNGE != 0 => {
                Some(parse_set(set, floor)?)
            }
            _ => return Err(Denial::AccessDenied),
        };
        let targets = plan(live, ranges.as_deref(), floor, &command)?;
        self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.history.push(Entry { command, expires });
        Ok(Batch {
            guard: self,
            targets,
        })
    }
}

fn digest(bytes: [u8; 32]) -> Result<Digest, Denial> {
    let value = Digest::new(bytes.into());
    if value == Digest::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(value)
}

fn uid(token: &str) -> Result<u32, Denial> {
    if !(1..=10).contains(&token.len())
        || token.starts_with('0')
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Denial::InvalidUidSet);
    }
    token.parse().map_err(|_| Denial::InvalidUidSet)
}

/// Bound inclusive widths before sorting and coalescing. No UID expansion.
fn parse_set(set: &str, policy: Policy) -> Result<Vec<UidRange>, Denial> {
    if set.len() > MAX_LINE {
        return Err(Denial::LimitExceeded);
    }
    let mut ranges = Vec::new();
    let mut remaining = policy.max_uids;
    for part in set.split(',') {
        if ranges.len() >= policy.max_ranges {
            return Err(Denial::LimitExceeded);
        }
        let (first, last) = match part.split_once(':') {
            Some((a, b)) => (uid(a)?, uid(b)?),
            None => {
                let single = uid(part)?;
                (single, single)
            }
        };
        let width = last
            .checked_sub(first)
            .ok_or(Denial::InvalidUidSet)?
            .checked_add(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Denial::LimitExceeded)?;
        remaining = remaining.checked_sub(width).ok_or(Denial::LimitExceeded)?;
        ranges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        ranges.push(UidRange { first, last });
    }
    ranges.sort_unstable_by_key(|r| r.first);
    ranges.dedup_by(|next, previous| {
        if next.first > previous.last {
            return false;
        }
        previous.last = previous.last.max(next.last);
        true
    });
    Ok(ranges)
}

fn plan(
    live: Live<'_>,
    ranges: Option<&[UidRange]>,
    floor: Policy,
    command: &Digest,
) -> Result<Vec<u32>, Denial> {
    let inventory = live.inventory.ok_or(Denial::InvalidInventory)?;
    if inventory.messages.len() > MAX_ROWS {
        return Err(Denial::LimitExceeded);
    }
    if inventory.exists != inventory.messages.len() {
        return Err(Denial::InvalidInventory);
    }
    let mut targets = Vec::new();
    targets
        .try_reserve(inventory.exists.min(floor.max_uids))
        .map_err(|_| Denial::Capacity)?;
    let mut previous = 0;
    let mut spans = ranges.into_iter().flatten().peekable();
    for message in inventory.messages {
        let row = message.live.row;
        let uid = row.value.uid;
        if row.key != live.binding.folder.key
            || row.uid_validity != live.binding.uid_validity
            || !(1..=i64::MAX as u64).contains(&row.value.modseq)
            || uid <= previous
        {
            return Err(Denial::InvalidInventory);
        }
        previous = uid;
        if !message.live.deleted {
            continue;
        }
        if ranges.is_some() {
            while spans.peek().is_some_and(|r| r.last < uid) {
                spans.next();
            }
            if spans.peek().is_none_or(|r| uid < r.first) {
                continue;
            }
        }
        // A per-message veto rejects the whole batch without revoking
        // permission to expunge unrelated messages in a later command.
        if message.legal_hold {
            return Err(Denial::LegalHold);
        }
        if message.retention_locked {
            return Err(Denial::RetentionLocked);
        }
        if targets.len() >= floor.max_uids {
            return Err(Denial::LimitExceeded);
        }
        let source = digest(message.content_digest)?;
        if floor.require_recoverable_copy || message.recoverable.is_some() {
            let copy = message.recoverable.ok_or(Denial::UnconfirmedCopy)?;
            if copy.binding != live.binding
                || copy.uid != uid
                || &digest(copy.command_digest)? != command
                || digest(copy.content_digest)? != source
            {
                return Err(Denial::UnconfirmedCopy);
            }
        }
        targets.push(uid);
    }
    Ok(targets)
}

#[must_use = "validate all actual removals before commit"]
pub struct Batch<'g> {
    guard: &'g Guard,
    targets: Vec<u32>,
}

impl Batch<'_> {
    /// Require exactly the planned deleted rows in UID order. In particular
    /// a successful empty match never authorizes an unrestricted purge.
    pub fn validate_effects(self, binding: Binding, removed: &[u32]) -> Result<(), Denial> {
        if binding != self.guard.binding {
            return Err(Denial::AccessDenied);
        }
        if removed != self.targets {
            return Err(Denial::UnexpectedRemoval);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expunge_vanished_plan::UidRow;
    use crate::idle_notify::FolderKey;
    use crate::notify_event_guard::Folder;
    use crate::qresync_plan::UidModSeq;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Command::{Expunge, UidExpunge};

    const KEY: FolderKey = FolderKey {
        user_id: 2,
        mailbox_id: 3,
        tag_id: 4,
    };
    const BINDING: Binding = Binding {
        folder: Folder {
            tenant_id: 1,
            key: KEY,
        },
        generation: Generation(5),
        uid_validity: 6,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        quarantined: false,
        eligible: true,
        read_only: false,
        grant: Grant::Active(&[Permission::Lookup, Permission::Read, Permission::Expunge]),
        policy: Policy::MAX,
        inventory: Some(Inventory {
            exists: 0,
            messages: &[],
        }),
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        command_digest: [7; 32],
        command: Expunge,
    };

    fn guard() -> Guard {
        Guard::bind_verified(BINDING, Policy::MAX).unwrap()
    }

    fn message(uid: u32) -> Message {
        Message {
            live: LiveMessage {
                row: UidRow {
                    key: KEY,
                    uid_validity: BINDING.uid_validity,
                    value: UidModSeq { uid, modseq: 1 },
                },
                deleted: true,
            },
            legal_hold: false,
            retention_locked: false,
            content_digest: [8; 32],
            recoverable: None,
        }
    }

    fn inventory(messages: &[Message]) -> Live<'_> {
        Live {
            inventory: Some(Inventory {
                exists: messages.len(),
                messages,
            }),
            ..LIVE
        }
    }

    fn run(
        g: &mut Guard,
        live: Live<'_>,
        command: Command<'_>,
        removed: &[u32],
    ) -> Result<(), Denial> {
        g.check(live, Request { command, ..REQUEST }, 0, || Ok(()))?
            .validate_effects(BINDING, removed)
    }

    #[test]
    fn rejects_invalid_binding_and_foreign_requests_before_any_latch() {
        for change in [
            |b: &mut Binding| b.folder.tenant_id = 0,
            |b: &mut Binding| b.folder.key.user_id = -1,
            |b: &mut Binding| b.folder.key.mailbox_id = 0,
            |b: &mut Binding| b.folder.key.tag_id = 0,
            |b: &mut Binding| b.uid_validity = 0,
            |b: &mut Binding| b.generation = Generation(0),
        ] {
            let mut binding = BINDING;
            change(&mut binding);
            assert_eq!(
                Guard::bind_verified(binding, Policy::MAX).err(),
                Some(Denial::AccessDenied)
            );
        }
        let held = Live {
            legal_hold: true,
            ..LIVE
        };
        for change in [
            |b: &mut Binding| b.folder.tenant_id = 9,
            |b: &mut Binding| b.folder.key.user_id = 9,
            |b: &mut Binding| b.folder.key.mailbox_id = 9,
            |b: &mut Binding| b.folder.key.tag_id = 9,
            |b: &mut Binding| b.uid_validity = 9,
            |b: &mut Binding| b.generation = Generation(9),
        ] {
            let mut g = guard();
            let mut binding = BINDING;
            change(&mut binding);
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.observe(Live { binding, ..held }),
                Err(Denial::AccessDenied)
            );
            for live in [
                held,
                Live {
                    quarantined: true,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.check(live, foreign, 0, || unreachable!()).err(),
                    Some(Denial::AccessDenied)
                );
            }
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.observe(held), Err(Denial::Terminal(Terminal::LegalHold)));
            assert_eq!(
                g.check(LIVE, foreign, 0, || unreachable!()).err(),
                Some(Denial::AccessDenied)
            );
            assert_eq!(
                g.observe(Live { binding, ..LIVE }),
                Err(Denial::AccessDenied)
            );
        }
    }

    #[test]
    fn terminal_evidence_escalates_without_authority_policy_inventory_or_time() {
        let mut g = guard();
        let mut live = Live {
            disabled: true,
            inventory: None,
            quarantined: true,
            ..LIVE
        };
        live.policy.max_uids = 0;
        for (change, why) in [
            (
                (|_: &mut Live<'_>| {}) as fn(&mut Live<'_>),
                Terminal::Disabled,
            ),
            (|l| l.grant = Grant::Revoked, Terminal::Revoked),
            (|l| l.compromised = true, Terminal::Compromised),
            (|l| l.locked = true, Terminal::Locked),
            (|l| l.immutable = true, Terminal::Immutable),
            (|l| l.legal_hold = true, Terminal::LegalHold),
        ] {
            change(&mut live);
            assert_eq!(
                g.check(live, REQUEST, -1, || unreachable!()).err(),
                Some(Denial::Terminal(why))
            );
            assert_eq!(g.observe(LIVE), Err(Denial::Terminal(why)));
        }
        assert_eq!(
            guard().observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Denial::Terminal(Terminal::Revoked))
        );
    }

    #[test]
    fn authority_precedes_quarantine_and_untrusted_command_checks() {
        let mut g = guard();
        let mut live = Live {
            inventory: None,
            ..LIVE
        };
        live.policy.command_mask = 0;
        for quarantined in [false, true] {
            live.quarantined = quarantined;
            assert_eq!(
                g.check(live, REQUEST, -1, || Err(Denial::AccessDenied))
                    .err(),
                Some(Denial::AccessDenied)
            );
            for blocked in [
                Live {
                    read_only: true,
                    ..live
                },
                Live {
                    eligible: false,
                    ..live
                },
                Live {
                    grant: Grant::Active(&[
                        Permission::Lookup,
                        Permission::Read,
                        Permission::SetDeleted,
                    ]),
                    ..live
                },
            ] {
                assert_eq!(
                    g.check(blocked, REQUEST, -1, || Ok(())).err(),
                    Some(Denial::AccessDenied)
                );
            }
        }
        assert_eq!(
            run(
                &mut g,
                Live {
                    quarantined: true,
                    ..LIVE
                },
                Expunge,
                &[]
            ),
            Err(Denial::Quarantined)
        );
        assert_eq!(run(&mut g, LIVE, Expunge, &[]), Ok(()));
    }

    #[test]
    fn quarantine_lifts_without_losing_a_valid_soft_delete_requirement() {
        let mut g = guard();
        let mut live = Live {
            quarantined: true,
            ..LIVE
        };
        live.policy.require_recoverable_copy = true;
        assert_eq!(run(&mut g, live, Expunge, &[]), Err(Denial::Quarantined));
        assert_eq!(
            run(&mut g, inventory(&[message(1)]), Expunge, &[1]),
            Err(Denial::UnconfirmedCopy)
        );
        assert_eq!(run(&mut g, LIVE, Expunge, &[]), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_refusal_and_stale_looser_policy() {
        let mut g = guard();
        let tight = Policy {
            max_ranges: 1,
            max_uids: 2,
            command_mask: Policy::UID_EXPUNGE,
            require_recoverable_copy: true,
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: tight,
                    ..LIVE
                },
                UidExpunge("1:3"),
                &[]
            ),
            Err(Denial::LimitExceeded)
        );
        for (command, reason) in [
            (Expunge, Denial::AccessDenied),
            (UidExpunge("1,2"), Denial::LimitExceeded),
            (UidExpunge("1:3"), Denial::LimitExceeded),
            (UidExpunge("1:2"), Denial::UnconfirmedCopy),
        ] {
            assert_eq!(
                run(&mut g, inventory(&[message(1)]), command, &[]),
                Err(reason)
            );
            assert!(g.held_floor == tight);
        }
        assert!(g.history.is_empty());
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_time_cannot_tighten_advance_or_sweep() {
        let mut g = guard();
        let initial = Policy {
            command_mask: Policy::EXPUNGE,
            ..Policy::MAX
        };
        let live = Live {
            policy: initial,
            ..LIVE
        };
        g.check(live, REQUEST, 1, || Ok(()))
            .unwrap()
            .validate_effects(BINDING, &[])
            .unwrap();
        let tight = Policy {
            max_ranges: 1,
            max_uids: 1,
            require_recoverable_copy: true,
            ..Policy::MAX
        };
        let disjoint = Policy {
            command_mask: Policy::UID_EXPUNGE,
            ..tight
        };
        assert_eq!(disjoint.validate(g.ceiling), Ok(()));
        for policy in [
            disjoint,
            Policy {
                command_mask: 0,
                ..tight
            },
            Policy {
                command_mask: 4,
                ..tight
            },
            Policy {
                max_ranges: 0,
                ..tight
            },
            Policy {
                max_uids: usize::MAX,
                ..tight
            },
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, REQUEST, 100, || Ok(()))
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX, i64::MAX - REPLAY_SECONDS + 1] {
            assert_eq!(
                g.check(
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    REQUEST,
                    now,
                    || Ok(())
                )
                .err(),
                Some(Denial::InvalidTime)
            );
        }
        assert!(g.held_floor == initial);
        assert_eq!((g.last_now, g.history.len()), (1, 1));
        assert_eq!(
            g.check(LIVE, REQUEST, 2, || Ok(())).err(),
            Some(Denial::Replay)
        );
    }

    #[test]
    fn expunge_only_removes_deleted_matches_and_vetoes_the_entire_batch() {
        let mut rows = [message(1), message(2), message(4), message(u32::MAX)];
        rows[1].live.deleted = false;
        rows[1].legal_hold = true;
        assert_eq!(
            run(&mut guard(), inventory(&rows), Expunge, &[1, 4, u32::MAX]),
            Ok(())
        );
        let subset = UidExpunge("4:5,1:3,3:4,4");
        assert_eq!(run(&mut guard(), inventory(&rows), subset, &[1, 4]), Ok(()));
        assert_eq!(
            run(&mut guard(), inventory(&rows), UidExpunge("2:3"), &[]),
            Ok(())
        );
        let mut g = guard();
        rows[2].retention_locked = true;
        for command in [Expunge, subset] {
            assert_eq!(
                run(&mut g, inventory(&rows), command, &[1]),
                Err(Denial::RetentionLocked)
            );
        }
        rows[2].legal_hold = true;
        assert_eq!(
            run(&mut g, inventory(&rows), subset, &[1]),
            Err(Denial::LegalHold)
        );
        assert_eq!(
            run(&mut g, inventory(&rows), UidExpunge("1:3"), &[1]),
            Ok(())
        );
    }

    #[test]
    fn confirm_each_recoverable_copy_under_the_exact_command_uid_and_binding() {
        let mut g = guard();
        let mut rows = [message(1), message(2)];
        let receipt = CopyReceipt {
            binding: BINDING,
            uid: 2,
            command_digest: REQUEST.command_digest,
            content_digest: rows[1].content_digest,
        };
        rows[0].recoverable = Some(CopyReceipt { uid: 1, ..receipt });
        let mut soft = inventory(&rows);
        soft.policy.require_recoverable_copy = true;
        assert_eq!(
            run(&mut g, soft, Expunge, &[]),
            Err(Denial::UnconfirmedCopy)
        );
        for bad in [
            CopyReceipt { uid: 1, ..receipt },
            CopyReceipt {
                binding: Binding {
                    uid_validity: 9,
                    ..BINDING
                },
                ..receipt
            },
            CopyReceipt {
                command_digest: [9; 32],
                ..receipt
            },
            CopyReceipt {
                content_digest: [9; 32],
                ..receipt
            },
        ] {
            rows[1].recoverable = Some(bad);
            assert_eq!(
                run(&mut g, inventory(&rows), Expunge, &[]),
                Err(Denial::UnconfirmedCopy)
            );
        }
        for bad in [
            CopyReceipt {
                command_digest: [0; 32],
                ..receipt
            },
            CopyReceipt {
                content_digest: [0; 32],
                ..receipt
            },
        ] {
            rows[1].recoverable = Some(bad);
            assert_eq!(
                run(&mut g, inventory(&rows), Expunge, &[]),
                Err(Denial::InvalidDigest)
            );
        }
        rows[1].recoverable = Some(receipt);
        rows[1].content_digest = [0; 32];
        assert_eq!(
            run(&mut g, inventory(&rows), Expunge, &[]),
            Err(Denial::InvalidDigest)
        );
        rows[1].content_digest = receipt.content_digest;
        rows[1].retention_locked = true;
        assert_eq!(
            run(&mut g, inventory(&rows), Expunge, &[]),
            Err(Denial::RetentionLocked)
        );
        rows[1].retention_locked = false;
        assert_eq!(run(&mut g, inventory(&rows), Expunge, &[1, 2]), Ok(()));
    }

    #[test]
    fn rejects_missing_truncated_foreign_or_ambiguous_inventory_and_extra_effects() {
        let mut g = guard();
        let mut foreign = message(1);
        foreign.live.row.key.tag_id = 9;
        let mut stale = message(1);
        stale.live.row.uid_validity = 7;
        let mut no_version = message(1);
        no_version.live.row.value.modseq = 0;
        let mut no_digest = message(1);
        no_digest.content_digest = [0; 32];
        assert_eq!(
            run(&mut g, inventory(&[no_digest]), Expunge, &[1]),
            Err(Denial::InvalidDigest)
        );
        for rows in [
            &[foreign][..],
            &[stale],
            &[no_version],
            &[message(0)],
            &[message(1), message(1)],
            &[message(2), message(1)],
        ] {
            assert_eq!(
                run(&mut g, inventory(rows), Expunge, &[]),
                Err(Denial::InvalidInventory)
            );
        }
        for inventory in [
            None,
            Some(Inventory {
                exists: 1,
                messages: &[],
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { inventory, ..LIVE }, Expunge, &[]),
                Err(Denial::InvalidInventory)
            );
        }
        let rows = [message(1), message(2)];
        let mut live = inventory(&rows);
        live.policy.max_uids = 1;
        assert_eq!(run(&mut g, live, Expunge, &[]), Err(Denial::LimitExceeded));
        for removed in [&[][..], &[1, 2], &[2]] {
            assert_eq!(
                run(&mut guard(), live, UidExpunge("1"), removed),
                Err(Denial::UnexpectedRemoval)
            );
        }
        let batch = g.check(LIVE, REQUEST, 0, || Ok(())).unwrap();
        assert_eq!(
            batch.validate_effects(
                Binding {
                    generation: Generation(8),
                    ..BINDING
                },
                &[]
            ),
            Err(Denial::AccessDenied)
        );
    }

    #[test]
    fn replay_is_per_command_and_reclaims_expired_entries_only() {
        let mut g = guard();
        let zero = Request {
            command_digest: [0; 32],
            ..REQUEST
        };
        assert_eq!(
            g.check(LIVE, zero, 0, || Ok(())).err(),
            Some(Denial::InvalidDigest)
        );
        let issue = |g: &mut Guard, key: usize, now| {
            use sha2::Digest as _;
            let command_digest = Sha256::digest(key.to_be_bytes()).into();
            g.check(
                LIVE,
                Request {
                    command_digest,
                    ..REQUEST
                },
                now,
                || Ok(()),
            )?
            .validate_effects(BINDING, &[])
        };
        assert_eq!(issue(&mut g, 0, 0), Ok(()));
        for key in 1..MAX_HISTORY {
            assert_eq!(issue(&mut g, key, 1), Ok(()));
        }
        assert_eq!(issue(&mut g, MAX_HISTORY, 1), Err(Denial::Capacity));
        assert_eq!(issue(&mut g, 0, REPLAY_SECONDS - 1), Err(Denial::Replay));
        assert_eq!(issue(&mut g, 0, REPLAY_SECONDS), Ok(()));
        assert_eq!(issue(&mut g, 1, REPLAY_SECONDS), Err(Denial::Replay));
        assert_eq!(issue(&mut g, 1, REPLAY_SECONDS + 1), Ok(()));
        assert_eq!(g.history.len(), 2);
    }

    #[test]
    fn uid_sets_are_strict_bounded_and_errors_are_redacted() {
        for bad in [
            "",
            "0",
            "01",
            "+2",
            "-0.0",
            "3:1",
            "*",
            "1:*",
            "1:",
            "1::2",
            ",1",
            "1,",
            "1,,2",
            "4294967296",
            "1 2",
            "1\r\n",
            "1\u{c}",
            "1\u{a0}",
            "1\u{2003}",
            "1\u{115f}",
            "1\u{1160}",
            "1\u{3164}",
            "1\u{ffa0}",
            "1\u{fe00}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{e01ef}",
            "1234567890,private",
        ] {
            assert_eq!(
                format!("{:?}", parse_set(bad, Policy::MAX).err()),
                "Some(InvalidUidSet)"
            );
        }
        for huge in ["1:4294967295", "1:4096,1", &"1".repeat(MAX_LINE + 1)] {
            assert_eq!(parse_set(huge, Policy::MAX), Err(Denial::LimitExceeded));
        }
        assert_eq!(
            parse_set("4294967295", Policy::MAX),
            Ok(vec![UidRange {
                first: u32::MAX,
                last: u32::MAX
            }])
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3501_4315),
            ..ProptestConfig::default()
        })]
        #[test]
        fn ranges_charge_original_width_and_preserve_exact_membership(
            spans in proptest::collection::vec((1u32..=64, 0u32..=8), 2..16)
        ) {
            let set = spans.iter().map(|(a, d)| format!("{a}:{}", a+d)).collect::<Vec<_>>().join(",");
            let max_uids = spans.iter().map(|(_, d)| *d as usize + 1).sum();
            let policy = Policy { max_uids, max_ranges: spans.len(), ..Policy::MAX };
            let parsed = parse_set(&set, policy).unwrap();
            let actual: Vec<_> = parsed.iter().flat_map(|r| r.first..=r.last).collect();
            let expected: BTreeSet<_> = spans.iter().flat_map(|(a,d)| *a..=a+d).collect();
            prop_assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
            prop_assert_eq!(parse_set(&set, Policy { max_uids: max_uids - 1, ..policy }), Err(Denial::LimitExceeded));
            prop_assert_eq!(parse_set(&set, Policy { max_ranges: spans.len() - 1, ..policy }), Err(Denial::LimitExceeded));
        }
    }

    #[test]
    fn role_scope_and_class_must_cover_every_permission_without_splicing() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let perms = BTreeSet::from(["users.read".to_owned(), "security.write".to_owned()]);
        assert_eq!(
            check_role(1, Some(1), 1, &classes, &perms, |_| false),
            Ok(())
        );
        for (scope, roles) in [(None, 1), (Some(2), 1), (Some(1), 0), (Some(1), 2)] {
            assert_eq!(
                check_role(1, scope, roles, &classes, &perms, |_| false),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(
            check_role(1, Some(1), 1, &classes, &perms, |p| p == "users.read"),
            Err(Denial::AccessDenied)
        );
        for p in [
            "users.impersonate",
            "users.create",
            "users.read.extra",
            "Users.read",
            "users.read\u{fe00}",
        ] {
            let mut mixed = perms.clone();
            mixed.insert(p.to_owned());
            assert_eq!(
                check_role(1, Some(1), 1, &classes, &mixed, |_| false),
                Err(Denial::AccessDenied)
            );
        }
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        assert_eq!(
            check_role(1, Some(1), 1, &mixed, &perms, |_| false),
            Err(Denial::AccessDenied)
        );
    }

    #[test]
    fn exact_parity_with_admin_permission_classes() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut count = 0;
        for line in table.lines().filter(|l| l.trim_start().starts_with("(\"")) {
            let (key, classes) = line.split_once(", &[").unwrap();
            let key = key.split('"').nth(1).unwrap();
            let classes: Vec<_> = classes.split('"').skip(1).step_by(2).collect();
            assert_eq!(permission_classes(key), classes);
            count += 1;
        }
        assert_eq!(count, 40);
    }
}
