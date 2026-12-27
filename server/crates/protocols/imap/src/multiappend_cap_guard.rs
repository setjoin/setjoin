//! RFC 3502 admission for one authenticated mailbox generation. Share a
//! TenantBudget across sessions. Keep the Guard across commands and deliver
//! lifecycle evidence even between literals. Serialize observation and commit.
//!
//! Check each declaration before continuing, stage the exact octets privately,
//! and discard the whole command on failure, cancellation or disconnect.
//! A reservation is local accounting only. Recheck authority and durable quota
//! under the mailbox lock and commit the entire batch in one transaction.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::appendlimit_guard::Totals;
use crate::flag_mutation_acl_guard::{self as flags, Operation};
use crate::idle_notify::FolderKey;
use crate::literal_plus_cap_guard::{MAX_TENANT_BYTES, MAX_TENANT_LITERALS};
use crate::multiappend_batch_plan::{
    self as plan, MAX_BATCH_BYTES, MAX_FLAGS, MAX_LITERAL_BYTES, MAX_MESSAGES,
};
use crate::notify_event_guard::Folder;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub mailbox_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_messages: usize,
    pub max_literal_bytes: u64,
    pub max_command_bytes: u64,
}

/// Trusted lifecycle evidence. Leave access absent on incomplete reads.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub revoked: bool,
    pub access: Option<Access<'a>>,
    pub policy: Policy,
}

/// Current evidence for the resolved destination, including any reservations
/// outside this TenantBudget. Quota zero means no space.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub tag_id: i64,
    pub eligible: bool,
    pub read_only: bool,
    pub rights: &'a EffectiveRights,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub quota_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Literal<'a> {
    pub bytes: u64,
    pub flags: &'a [&'a str],
    /// Decoded date-time without quotes. None requests delivery time.
    pub internal_date: Option<&'a str>,
}

/// Fixed diagnostics. Map refusals to generic wire errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    LegalHold,
    Immutable,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    InvalidFlag,
    InvalidInternalDate,
    InvalidLiteral,
    CountLimit,
    LiteralLimit,
    CommandLimit,
    TenantLimit,
    OverQuota,
    Overflow,
    Unavailable,
    Aborted,
}

#[derive(Default)]
struct Usage {
    active: Totals,
    // Each key has at least one active literal, so the tenant cap bounds this map.
    by_mailbox: HashMap<i64, u64>,
}

pub struct TenantBudget {
    tenant_id: i64,
    limits: Totals,
    usage: Mutex<Usage>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, max_messages: usize, max_bytes: u64) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_TENANT_LITERALS).contains(&max_messages)
            || !(1..=MAX_TENANT_BYTES).contains(&max_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            limits: Totals {
                messages: max_messages,
                bytes: max_bytes,
            },
            usage: Mutex::default(),
        })
    }

    pub fn bind(
        &self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<Guard<'_>, Error> {
        require_direct_user(user, mailbox)?;
        self.bind_verified(
            Binding {
                tenant_id: self.tenant_id,
                user_id: user.user().get(),
                mailbox_id: mailbox.mailbox().get(),
                generation: user.generation(),
            },
            user.domain_id(),
        )
    }

    fn bind_verified(&self, binding: Binding, domain: Option<i64>) -> Result<Guard<'_>, Error> {
        if domain != Some(self.tenant_id)
            || binding.tenant_id != self.tenant_id
            || binding.user_id <= 0
            || binding.mailbox_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        Ok(Guard {
            tenant: self,
            binding,
            terminal: None,
            last_now: 0,
        })
    }
}

fn require_direct_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Result<(), Error> {
    if user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || user.generation() == Generation(0)
        || mailbox.generation() != user.generation()
        || mailbox.require_mutate().is_err()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

pub struct Guard<'t> {
    tenant: &'t TenantBudget,
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
}

impl<'t> Guard<'t> {
    /// Record the first matching terminal reason, independently of admission.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.legal_hold {
            Error::LegalHold
        } else if live.immutable {
            Error::Immutable
        } else if live.revoked
            || live
                .access
                .is_some_and(|a| matches!(a.rights.as_grant(), Grant::Revoked))
        {
            Error::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// No continuation or charge yet. Supply the resolved tag and complete
    /// flag allowlist for this generation. Revoke on changes to that list.
    pub fn start<'g>(&'g mut self, tag_id: i64, allowed_flags: &'g [&'g str]) -> Command<'g, 't> {
        let binding = self.binding;
        let reservation = Reservation {
            tenant: self.tenant,
            mailbox_id: binding.mailbox_id,
            totals: Totals::default(),
        };
        Command {
            guard: self,
            folder: Folder {
                tenant_id: binding.tenant_id,
                key: FolderKey {
                    user_id: binding.user_id,
                    mailbox_id: binding.mailbox_id,
                    tag_id,
                },
            },
            allowed_flags,
            used: [false; MAX_FLAGS],
            largest: 0,
            pending: None,
            reservation: Some(reservation),
        }
    }
}

/// Keep the receipt alive through commit or rollback.
#[must_use]
pub struct Reservation<'t> {
    tenant: &'t TenantBudget,
    mailbox_id: i64,
    totals: Totals,
}

fn add(totals: Totals, bytes: u64) -> Result<Totals, Error> {
    Ok(Totals {
        messages: totals.messages.checked_add(1).ok_or(Error::Overflow)?,
        bytes: totals.bytes.checked_add(bytes).ok_or(Error::Overflow)?,
    })
}

impl Reservation<'_> {
    pub fn totals(&self) -> Totals {
        self.totals
    }

    // None rechecks the entire pending charge, including other sessions.
    fn reserve(&mut self, access: Access<'_>, additional: Option<u64>) -> Result<(), Error> {
        let base = access
            .used_bytes
            .checked_add(access.reserved_bytes)
            .and_then(|n| n.checked_add(additional.unwrap_or_default()))
            .ok_or(Error::Overflow)?;
        let mut usage = self.tenant.usage.lock().map_err(|_| Error::Unavailable)?;
        let pending = usage
            .by_mailbox
            .get(&self.mailbox_id)
            .copied()
            .unwrap_or_default();
        if base.checked_add(pending).ok_or(Error::Overflow)? > access.quota_bytes {
            return Err(Error::OverQuota);
        }
        let Some(bytes) = additional else {
            return Ok(());
        };
        let active = add(usage.active, bytes)?;
        if active.messages > self.tenant.limits.messages || active.bytes > self.tenant.limits.bytes
        {
            return Err(Error::TenantLimit);
        }
        let totals = add(self.totals, bytes)?;
        let projected = pending.checked_add(bytes).ok_or(Error::Overflow)?;
        if let Some(current) = usage.by_mailbox.get_mut(&self.mailbox_id) {
            *current = projected;
        } else {
            usage
                .by_mailbox
                .try_reserve(1)
                .map_err(|_| Error::Unavailable)?;
            usage.by_mailbox.insert(self.mailbox_id, projected);
        }
        usage.active = active;
        self.totals = totals;
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.totals.messages == 0 {
            return;
        }
        let Ok(mut usage) = self.tenant.usage.lock() else {
            return;
        };
        let (Some(messages), Some(bytes), Some(pending)) = (
            usage.active.messages.checked_sub(self.totals.messages),
            usage.active.bytes.checked_sub(self.totals.bytes),
            usage.by_mailbox.get_mut(&self.mailbox_id),
        ) else {
            return;
        };
        let Some(left) = pending.checked_sub(self.totals.bytes) else {
            return;
        };
        if left == 0 {
            usage.by_mailbox.remove(&self.mailbox_id);
        } else {
            *pending = left;
        }
        usage.active = Totals { messages, bytes };
    }
}

/// No message data or client-supplied flag strings are retained.
pub struct Command<'g, 't> {
    guard: &'g mut Guard<'t>,
    folder: Folder,
    allowed_flags: &'g [&'g str],
    used: [bool; MAX_FLAGS],
    largest: u64,
    pending: Option<u64>,
    reservation: Option<Reservation<'t>>,
}

impl<'t> Command<'_, 't> {
    /// Discard the entire prefix, including any incomplete literal.
    pub fn abort(&mut self) {
        self.reservation = None;
    }

    /// Unrelated notifications neither disclose nor abort this command.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        let result = self.guard.observe(live);
        if live.binding == self.guard.binding && result.is_err() {
            self.abort();
        }
        result
    }

    /// Unlike a notification, any failed command step discards the prefix.
    /// Observe first, even if the command is already aborted.
    fn check<'s>(
        &mut self,
        live: Snapshot<'s>,
        now: i64,
    ) -> Result<(Reservation<'t>, Access<'s>), Error> {
        let observation = self.guard.observe(live);
        let reservation = self.reservation.take();
        observation?;
        let reservation = reservation.ok_or(Error::Aborted)?;
        if now < 0 || now < self.guard.last_now {
            return Err(Error::InvalidTime);
        }
        let access = live.access.ok_or(Error::AccessDenied)?;
        if self.folder.key.tag_id <= 0
            || access.tag_id != self.folder.key.tag_id
            || !access.eligible
            || access.read_only
            || !access.rights.allows(Permission::Lookup)
            || !access.rights.allows(Permission::Read)
            || !access.rights.allows(Permission::Insert)
        {
            return Err(Error::AccessDenied);
        }
        let policy = live.policy;
        if !(1..=MAX_MESSAGES).contains(&policy.max_messages)
            || !(1..=MAX_LITERAL_BYTES).contains(&policy.max_literal_bytes)
            || !(policy.max_literal_bytes..=MAX_BATCH_BYTES).contains(&policy.max_command_bytes)
            || policy.max_messages > reservation.tenant.limits.messages
            || policy.max_command_bytes > reservation.tenant.limits.bytes
            || self.allowed_flags.len() > MAX_FLAGS
        {
            return Err(Error::InvalidPolicy);
        }
        check_limits(policy, reservation.totals, self.largest)?;
        for (&used, &name) in self.used.iter().zip(self.allowed_flags) {
            if used {
                self.authorize(access, &[name])?;
            }
        }
        Ok((reservation, access))
    }

    fn authorize(&self, access: Access<'_>, requested: &[&str]) -> Result<(), Error> {
        flags::Snapshot {
            folder: self.folder,
            rights: access.rights,
            read_only: access.read_only,
            immutable_keywords: &[],
        }
        .authorize_store(self.folder, &[], Operation::Add, requested)
        .map_err(|err| match err {
            flags::Error::AccessDenied => Error::AccessDenied,
            _ => Error::InvalidFlag,
        })
    }

    /// Use the parsed literal octet count, excluding framing. Zero cancels.
    pub fn begin_literal(
        &mut self,
        live: Snapshot<'_>,
        now: i64,
        literal: Literal<'_>,
    ) -> Result<(), Error> {
        let (mut reservation, access) = self.check(live, now)?;
        if self.pending.is_some() || literal.bytes == 0 {
            return Err(Error::InvalidLiteral);
        }
        let totals = add(reservation.totals, literal.bytes)?;
        check_limits(live.policy, totals, literal.bytes)?;
        // Share the RFC date-time grammar, ASCII flag checks and allowlist
        // with whole-batch preflight. STORE also excludes system aliases.
        let dest = plan::Snapshot {
            key: self.folder.key,
            rights: access.rights,
            read_only: access.read_only,
            used_bytes: access.used_bytes,
            limit_bytes: access.quota_bytes,
            quota_roots: &[],
            allowed_flags: self.allowed_flags,
        };
        let entry = plan::Entry {
            key: self.folder.key,
            literal_bytes: literal.bytes,
            flags: literal.flags,
            internal_date: literal.internal_date,
        };
        plan::plan_multiappend(dest, &[entry]).map_err(|err| match err {
            plan::Error::InvalidInternalDate => Error::InvalidInternalDate,
            plan::Error::InvalidFlag => Error::InvalidFlag,
            plan::Error::Overflow => Error::Overflow,
            plan::Error::OverQuota(_) => Error::OverQuota,
            _ => Error::AccessDenied,
        })?;
        self.authorize(access, literal.flags)?;
        let mut used = self.used;
        for flag in literal.flags {
            let index = self
                .allowed_flags
                .iter()
                .position(|f| f.eq_ignore_ascii_case(flag))
                .ok_or(Error::InvalidFlag)?;
            *used.get_mut(index).ok_or(Error::InvalidFlag)? = true;
        }
        reservation.reserve(access, Some(literal.bytes))?;
        self.used = used;
        self.largest = self.largest.max(literal.bytes);
        self.pending = Some(literal.bytes);
        self.guard.last_now = now;
        self.reservation = Some(reservation);
        Ok(())
    }

    /// Pass the measured number of privately staged octets, never the marker.
    pub fn complete_literal(
        &mut self,
        live: Snapshot<'_>,
        now: i64,
        actual_bytes: u64,
    ) -> Result<(), Error> {
        let (mut reservation, access) = self.check(live, now)?;
        if self.pending != Some(actual_bytes) {
            return Err(Error::InvalidLiteral);
        }
        reservation.reserve(access, None)?;
        self.pending = None;
        self.guard.last_now = now;
        self.reservation = Some(reservation);
        Ok(())
    }

    /// Call only after verifying the command terminator.
    pub fn finish(mut self, live: Snapshot<'_>, now: i64) -> Result<Reservation<'t>, Error> {
        let (mut reservation, access) = self.check(live, now)?;
        if self.pending.is_some() || reservation.totals.messages == 0 {
            return Err(Error::InvalidLiteral);
        }
        reservation.reserve(access, None)?;
        self.guard.last_now = now;
        Ok(reservation)
    }
}

fn check_limits(policy: Policy, totals: Totals, largest: u64) -> Result<(), Error> {
    if totals.messages > policy.max_messages {
        return Err(Error::CountLimit);
    }
    if largest > policy.max_literal_bytes {
        return Err(Error::LiteralLimit);
    }
    if totals.bytes > policy.max_command_bytes {
        return Err(Error::CommandLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_messages: 2,
        max_literal_bytes: 6,
        max_command_bytes: 10,
    };
    const FLAGS: &[&str] = &[r"\Seen", "project"];
    const LITERAL: Literal<'static> = Literal {
        bytes: 4,
        flags: &[r"\seen", "Project"],
        internal_date: Some("29-Feb-2000 23:59:59 -0330"),
    };

    fn live(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            revoked: false,
            access: Some(Access {
                tag_id: 5,
                eligible: true,
                read_only: false,
                rights,
                used_bytes: 8,
                reserved_bytes: 2,
                quota_bytes: 20,
            }),
            policy: POLICY,
        }
    }

    fn bind(tenant: &TenantBudget) -> Result<Guard<'_>, Error> {
        tenant.bind_verified(BINDING, Some(1))
    }

    fn append(command: &mut Command<'_, '_>, live: Snapshot<'_>, bytes: u64) -> Result<(), Error> {
        command.begin_literal(live, 1, Literal { bytes, ..LITERAL })?;
        command.complete_literal(live, 1, bytes)
    }

    fn released(tenant: &TenantBudget) {
        let usage = tenant.usage.lock().unwrap();
        assert_eq!(usage.active, Totals::default());
        assert!(usage.by_mailbox.is_empty());
    }

    #[test]
    fn binding_and_foreign_events_are_isolated() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        for domain in [None, Some(2)] {
            assert_eq!(
                tenant.bind_verified(BINDING, domain).err(),
                Some(Error::AccessDenied)
            );
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                mailbox_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                tenant.bind_verified(binding, Some(1)).err(),
                Some(Error::AccessDenied)
            );
        }
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let healthy = live(&rights);
        for binding in [
            Binding {
                tenant_id: 7,
                ..BINDING
            },
            Binding {
                user_id: 7,
                ..BINDING
            },
            Binding {
                mailbox_id: 7,
                ..BINDING
            },
            Binding {
                generation: Generation(7),
                ..BINDING
            },
        ] {
            let mut guard = bind(&tenant)?;
            let foreign = Snapshot {
                binding,
                legal_hold: true,
                ..healthy
            };
            assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
            guard.observe(healthy)?;
            assert_eq!(
                guard.observe(Snapshot {
                    revoked: true,
                    ..healthy
                }),
                Err(Error::Revoked)
            );
            assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
            assert_eq!(guard.observe(healthy), Err(Error::Revoked));
        }
        Ok(())
    }

    #[test]
    fn foreign_notification_is_ignored_but_a_foreign_command_step_aborts() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 2, 10)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let healthy = live(&rights);
        let foreign = Snapshot {
            binding: Binding {
                mailbox_id: 8,
                ..BINDING
            },
            legal_hold: true,
            ..healthy
        };
        let mut guard = bind(&tenant)?;
        let mut command = guard.start(5, FLAGS);
        command.begin_literal(healthy, 1, LITERAL)?;
        assert_eq!(command.observe(foreign), Err(Error::AccessDenied));
        command.complete_literal(healthy, 1, 4)?;
        assert_eq!(
            command.begin_literal(foreign, 2, LITERAL),
            Err(Error::AccessDenied)
        );
        assert_eq!(command.finish(healthy, 2).err(), Some(Error::Aborted));
        guard.observe(healthy)?;
        released(&tenant);
        Ok(())
    }

    #[test]
    fn policy_above_tenant_ceiling_cannot_poison_the_clock() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 2, 10)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let healthy = live(&rights);
        let mut guard = bind(&tenant)?;
        for policy in [
            Policy {
                max_messages: 3,
                ..POLICY
            },
            Policy {
                max_command_bytes: 11,
                ..POLICY
            },
        ] {
            let mut command = guard.start(5, FLAGS);
            append(&mut command, healthy, 4)?;
            let invalid = Snapshot { policy, ..healthy };
            assert_eq!(
                command.finish(invalid, i64::MAX).err(),
                Some(Error::InvalidPolicy)
            );
            assert_eq!(guard.last_now, 1);
            released(&tenant);
        }
        Ok(())
    }

    #[test]
    fn first_reason_wins_even_with_missing_access_bad_clock_and_bad_policy() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let healthy = live(&rights);
        for (legal_hold, immutable, reason) in [
            (true, true, Error::LegalHold),
            (false, true, Error::Immutable),
            (false, false, Error::Revoked),
        ] {
            let mut guard = bind(&tenant)?;
            let mut command = guard.start(5, FLAGS);
            append(&mut command, healthy, 4)?;
            let terminal = Snapshot {
                legal_hold,
                immutable,
                revoked: true,
                access: None,
                policy: Policy {
                    max_messages: 0,
                    ..POLICY
                },
                ..healthy
            };
            assert_eq!(command.begin_literal(terminal, -1, LITERAL), Err(reason));
            released(&tenant);
            assert_eq!(command.finish(healthy, -1).err(), Some(reason));
            assert_eq!(
                guard.observe(Snapshot {
                    legal_hold: true,
                    ..healthy
                }),
                Err(reason)
            );
            assert_eq!(guard.last_now, 1);
        }
        Ok(())
    }

    #[test]
    fn notification_and_revoked_grant_survive_abort() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let denied = evaluate(Grant::Revoked, "");
        let mut guard = bind(&tenant)?;
        let mut command = guard.start(5, FLAGS);
        command.abort();
        assert_eq!(
            command.complete_literal(live(&denied), -1, 0),
            Err(Error::Revoked)
        );
        assert_eq!(guard.observe(live(&rights)), Err(Error::Revoked));

        let mut other = bind(&tenant)?;
        let mut command = other.start(5, FLAGS);
        command.begin_literal(live(&rights), 0, LITERAL)?;
        assert_eq!(
            command.observe(Snapshot {
                immutable: true,
                ..live(&rights)
            }),
            Err(Error::Immutable)
        );
        released(&tenant);
        assert_eq!(
            command.complete_literal(live(&rights), 0, 4),
            Err(Error::Immutable)
        );
        Ok(())
    }

    #[test]
    fn exact_limits_and_clock_across_commands() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 2, 10)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let mut guard = bind(&tenant)?;
        let mut command = guard.start(5, FLAGS);
        append(&mut command, snapshot, 4)?;
        append(&mut command, snapshot, 6)?;
        let receipt = command.finish(snapshot, 3)?;
        assert_eq!(
            receipt.totals(),
            Totals {
                messages: 2,
                bytes: 10
            }
        );
        drop(receipt);
        released(&tenant);
        for now in [-1, 2] {
            assert_eq!(
                guard.start(5, FLAGS).begin_literal(snapshot, now, LITERAL),
                Err(Error::InvalidTime)
            );
        }
        guard.start(5, FLAGS).begin_literal(snapshot, 3, LITERAL)?;
        released(&tenant);
        Ok(())
    }

    #[test]
    fn limits_and_cancellation_abort_the_entire_prefix() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let mut guard = bind(&tenant)?;
        for (first, second, expected) in [
            (4, 0, Error::InvalidLiteral),
            (4, 7, Error::LiteralLimit),
            (5, 6, Error::CommandLimit),
            (4, u64::MAX, Error::Overflow),
        ] {
            let mut command = guard.start(5, FLAGS);
            append(&mut command, snapshot, first)?;
            assert_eq!(append(&mut command, snapshot, second), Err(expected));
            released(&tenant);
            assert_eq!(command.finish(snapshot, 1).err(), Some(Error::Aborted));
        }
        let mut command = guard.start(5, FLAGS);
        append(&mut command, snapshot, 1)?;
        append(&mut command, snapshot, 1)?;
        assert_eq!(append(&mut command, snapshot, 1), Err(Error::CountLimit));
        released(&tenant);
        Ok(())
    }

    #[test]
    fn measured_lengths_and_order_are_mandatory() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let mut guard = bind(&tenant)?;
        assert_eq!(
            guard.start(5, FLAGS).finish(snapshot, 1).err(),
            Some(Error::InvalidLiteral)
        );
        for actual in [0, 3, 5, u64::MAX] {
            let mut command = guard.start(5, FLAGS);
            append(&mut command, snapshot, 4)?;
            command.begin_literal(snapshot, 1, LITERAL)?;
            assert_eq!(
                command.complete_literal(snapshot, 1, actual),
                Err(Error::InvalidLiteral)
            );
            assert_eq!(command.finish(snapshot, 1).err(), Some(Error::Aborted));
            released(&tenant);
        }
        let mut command = guard.start(5, FLAGS);
        command.begin_literal(snapshot, 1, LITERAL)?;
        assert_eq!(
            command.finish(snapshot, 1).err(),
            Some(Error::InvalidLiteral)
        );
        let mut command = guard.start(5, FLAGS);
        command.begin_literal(snapshot, 1, LITERAL)?;
        assert_eq!(
            command.begin_literal(snapshot, 1, LITERAL),
            Err(Error::InvalidLiteral)
        );
        released(&tenant);
        Ok(())
    }

    #[test]
    fn invalid_limits_never_advance_time_or_consume_space() -> Result<(), Error> {
        for (count, bytes) in [
            (0, 1),
            (1, 0),
            (MAX_TENANT_LITERALS + 1, 1),
            (1, MAX_TENANT_BYTES + 1),
        ] {
            assert_eq!(
                TenantBudget::new(1, count, bytes).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let tenant = TenantBudget::new(1, MAX_TENANT_LITERALS, MAX_TENANT_BYTES)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let healthy = live(&rights);
        let mut guard = bind(&tenant)?;
        for policy in [
            Policy {
                max_messages: 0,
                ..POLICY
            },
            Policy {
                max_messages: MAX_MESSAGES + 1,
                ..POLICY
            },
            Policy {
                max_literal_bytes: 0,
                ..POLICY
            },
            Policy {
                max_literal_bytes: MAX_LITERAL_BYTES + 1,
                max_command_bytes: MAX_BATCH_BYTES,
                ..POLICY
            },
            Policy {
                max_command_bytes: 5,
                ..POLICY
            },
            Policy {
                max_command_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
        ] {
            let bad = Snapshot { policy, ..healthy };
            assert_eq!(
                guard.start(5, FLAGS).begin_literal(bad, i64::MAX, LITERAL),
                Err(Error::InvalidPolicy)
            );
            assert_eq!(guard.last_now, 0);
            released(&tenant);
        }
        let mut command = guard.start(5, FLAGS);
        append(&mut command, healthy, 6)?;
        let reduced = Snapshot {
            policy: Policy {
                max_literal_bytes: 5,
                ..POLICY
            },
            ..healthy
        };
        assert_eq!(command.finish(reduced, 2).err(), Some(Error::LiteralLimit));
        assert_eq!(guard.last_now, 1);
        released(&tenant);
        Ok(())
    }

    #[test]
    fn acl_changes_and_quota_shrink_fail_at_finish() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let no_seen = evaluate(DelegateRole::Owner.grant(), "-s");
        let no_insert = evaluate(DelegateRole::Owner.grant(), "-i");
        let snapshot = live(&rights);
        let access = snapshot.access.unwrap();
        let mut guard = bind(&tenant)?;
        for (changed, reason) in [
            (
                Access {
                    tag_id: 6,
                    ..access
                },
                Error::AccessDenied,
            ),
            (
                Access {
                    read_only: true,
                    ..access
                },
                Error::AccessDenied,
            ),
            (
                Access {
                    eligible: false,
                    ..access
                },
                Error::AccessDenied,
            ),
            (
                Access {
                    rights: &no_seen,
                    ..access
                },
                Error::AccessDenied,
            ),
            (
                Access {
                    rights: &no_insert,
                    ..access
                },
                Error::AccessDenied,
            ),
            (
                Access {
                    quota_bytes: 13,
                    ..access
                },
                Error::OverQuota,
            ),
            (
                Access {
                    reserved_bytes: u64::MAX,
                    ..access
                },
                Error::Overflow,
            ),
            (
                Access {
                    used_bytes: u64::MAX - 2,
                    ..access
                },
                Error::Overflow,
            ),
        ] {
            let mut command = guard.start(5, FLAGS);
            append(&mut command, snapshot, 4)?;
            let changed = Snapshot {
                access: Some(changed),
                ..snapshot
            };
            assert_eq!(command.finish(changed, 2).err(), Some(reason));
            released(&tenant);
        }
        Ok(())
    }

    #[test]
    fn shared_headroom_and_tenant_charges_last_until_receipt_drop() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        for (count, bytes) in [(2, 20), (4, 10)] {
            let tenant = TenantBudget::new(1, count, bytes)?;
            let snapshot = live(&rights);
            let mut first = bind(&tenant)?;
            let mut command = first.start(5, FLAGS);
            append(&mut command, snapshot, 6)?;
            append(&mut command, snapshot, 4)?;
            let receipt = command.finish(snapshot, 1)?;
            let mut second = bind(&tenant)?;
            assert_eq!(
                append(&mut second.start(5, FLAGS), snapshot, 1),
                Err(Error::OverQuota)
            );
            let binding = Binding {
                mailbox_id: 9,
                ..BINDING
            };
            let mut other = tenant.bind_verified(binding, Some(1))?;
            let elsewhere = Snapshot {
                binding,
                ..snapshot
            };
            assert_eq!(
                append(&mut other.start(5, FLAGS), elsewhere, 1),
                Err(Error::TenantLimit)
            );
            drop(receipt);
            append(&mut other.start(5, FLAGS), elsewhere, 1)?;
            released(&tenant);
        }
        Ok(())
    }

    #[test]
    fn abort_releases_only_its_own_mailbox_charge() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let mut first = bind(&tenant)?;
        let mut second = bind(&tenant)?;
        let mut keep = first.start(5, FLAGS);
        append(&mut keep, snapshot, 6)?;
        let mut cancel = second.start(5, FLAGS);
        append(&mut cancel, snapshot, 4)?;
        cancel.abort();
        assert_eq!(append(&mut cancel, snapshot, 1), Err(Error::Aborted));
        assert_eq!(
            append(&mut second.start(5, FLAGS), snapshot, 5),
            Err(Error::OverQuota)
        );
        append(&mut keep, snapshot, 4)?;
        drop(keep.finish(snapshot, 1)?);
        released(&tenant);
        Ok(())
    }

    #[test]
    fn date_and_flag_grammar_reject_invisibles_and_malformed_values() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, 4, 20)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let mut guard = bind(&tenant)?;
        let mut reject = |allowed: &[&str], literal: Literal<'_>, expected| {
            let mut command = guard.start(5, allowed);
            assert_eq!(command.begin_literal(snapshot, 1, literal), Err(expected));
            assert_eq!(command.finish(snapshot, 1).err(), Some(Error::Aborted));
        };
        for date in [
            "29-Feb-1900 23:59:59 -0330",
            " 1-Jan-2024 24:00:00 +0000",
            "01-Apr-2024 00:00:00 +2360",
        ] {
            reject(
                FLAGS,
                Literal {
                    internal_date: Some(date),
                    ..LITERAL
                },
                Error::InvalidInternalDate,
            );
        }
        for flag in [r"\Recent", "two words", "unknown", "$seen"] {
            reject(
                FLAGS,
                Literal {
                    flags: &[flag],
                    ..LITERAL
                },
                Error::InvalidFlag,
            );
        }
        for c in [
            '\x0c',
            '\r',
            '\n',
            '\u{85}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{200b}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let date = format!("29-Feb-2000{c}23:59:59 -0330");
            reject(
                FLAGS,
                Literal {
                    internal_date: Some(&date),
                    ..LITERAL
                },
                Error::InvalidInternalDate,
            );
            let flag = format!("pro{c}ject");
            reject(
                &[&flag],
                Literal {
                    flags: &[&flag],
                    ..LITERAL
                },
                Error::InvalidFlag,
            );
        }
        released(&tenant);
        Ok(())
    }
}
