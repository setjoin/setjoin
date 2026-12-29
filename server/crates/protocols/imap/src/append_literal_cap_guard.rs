//! Synchronizing APPEND and MULTIAPPEND admission. Share one budget per tenant
//! and retain the bound guard across commands until fresh authentication.
//! Stage bytes privately. Any error, disconnect or cancellation discards the
//! entire batch. Only a finished reservation may accompany the atomic write.
//! Recheck authority and durable quota under the mailbox lock at commit.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::appendlimit_guard::Totals;
use crate::flag_mutation_acl_guard::{self as flags, Operation};
use crate::literal_plus_cap_guard::{MAX_TENANT_BYTES, MAX_TENANT_LITERALS};
use crate::multiappend_batch_plan::{
    MAX_BATCH_BYTES, MAX_FLAGS, MAX_FLAG_BYTES, MAX_LITERAL_BYTES, MAX_MESSAGES,
};
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_literal_bytes: u64,
    pub max_batch_bytes: u64,
    pub max_messages: usize,
    pub max_keywords_per_message: usize,
    pub max_keyword_bytes: usize,
    pub max_messages_per_keyword: usize,
    pub max_tenant_bytes: u64,
    pub max_tenant_messages: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_literal_bytes: MAX_LITERAL_BYTES,
            max_batch_bytes: MAX_BATCH_BYTES,
            max_messages: MAX_MESSAGES,
            max_keywords_per_message: MAX_FLAGS,
            max_keyword_bytes: MAX_FLAG_BYTES,
            max_messages_per_keyword: MAX_MESSAGES,
            max_tenant_bytes: MAX_TENANT_BYTES,
            max_tenant_messages: MAX_TENANT_LITERALS,
        }
    }
}

/// Fixed diagnostics only. Never echo markers, flags, identifiers or content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Fenced,
    InvalidPolicy,
    InvalidTime,
    InvalidMarker,
    LiteralLimit,
    BatchLimit,
    CountLimit,
    InvalidFlag,
    KeywordLimit,
    InvalidMessage,
    OverQuota,
    TenantLimit,
    Overflow,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub folder: Folder,
    pub generation: Generation,
}

/// Fresh, independently resolved evidence. Omit access on an incomplete
/// read, including when only the terminal mailbox state is known.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub frozen: bool,
    pub access: Option<Access<'a>>,
}

#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub rights: &'a EffectiveRights,
    pub eligible: bool,
    pub read_only: bool,
    pub used_bytes: u64,
    /// Other reservations, excluding the local tenant budget.
    pub reserved_bytes: u64,
    pub quota_bytes: u64,
}

#[derive(Default)]
struct Usage {
    active: Totals,
    // One entry per nonempty mailbox, bounded by active message count.
    by_mailbox: HashMap<i64, u64>,
}

pub struct TenantBudget {
    tenant_id: i64,
    policy: Policy,
    usage: Mutex<Usage>,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl TenantBudget {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_LITERAL_BYTES).contains(&policy.max_literal_bytes)
            || !(policy.max_literal_bytes..=MAX_BATCH_BYTES).contains(&policy.max_batch_bytes)
            || !(1..=MAX_MESSAGES).contains(&policy.max_messages)
            || !(1..=MAX_FLAGS).contains(&policy.max_keywords_per_message)
            || !(1..=MAX_FLAG_BYTES).contains(&policy.max_keyword_bytes)
            || !(1..=MAX_MESSAGES).contains(&policy.max_messages_per_keyword)
            || !(policy.max_batch_bytes..=MAX_TENANT_BYTES).contains(&policy.max_tenant_bytes)
            || !(policy.max_messages..=MAX_TENANT_LITERALS).contains(&policy.max_tenant_messages)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            usage: Mutex::default(),
        })
    }

    /// Supply the complete destination flag allowlist for this generation.
    /// Rotate the generation on authority or flag policy changes.
    pub fn bind<'a>(
        &'a self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        folder: Folder,
        allowed_flags: &'a [&'a str],
    ) -> Result<Guard<'a>, Error> {
        require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
        require_direct_user(false, mailbox.impersonator(), mailbox.agent_grant_id())?;
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != mailbox.actor()
            || user.generation() != mailbox.generation()
            || user.generation() == Generation(0)
            || mailbox.require_mutate().is_err()
        {
            return Err(Error::AccessDenied);
        }
        self.bind_verified(
            user.user(),
            mailbox.mailbox(),
            Binding {
                folder,
                generation: user.generation(),
            },
            allowed_flags,
        )
    }

    fn bind_verified<'a>(
        &'a self,
        actor: ActorId,
        mailbox: MailboxId,
        binding: Binding,
        allowed_flags: &'a [&'a str],
    ) -> Result<Guard<'a>, Error> {
        let folder = binding.folder;
        if binding.generation == Generation(0)
            || folder.tenant_id != self.tenant_id
            || folder.key.user_id != actor.get()
            || folder.key.mailbox_id != mailbox.get()
            || folder.key.tag_id <= 0
        {
            return Err(Error::AccessDenied);
        }
        if allowed_flags.len() > MAX_FLAGS {
            return Err(Error::InvalidPolicy);
        }
        let mut remaining = allowed_flags;
        while let Some((flag, rest)) = remaining.split_first() {
            if flag.is_empty()
                || flag.len() > MAX_FLAG_BYTES
                || !flag.bytes().all(|b| b.is_ascii_graphic())
                || rest.iter().any(|other| other.eq_ignore_ascii_case(flag))
            {
                return Err(Error::InvalidPolicy);
            }
            remaining = rest;
        }
        Ok(Guard {
            budget: self,
            binding,
            allowed_flags,
            fenced: AtomicBool::new(false),
        })
    }
}

pub struct Guard<'a> {
    budget: &'a TenantBudget,
    binding: Binding,
    allowed_flags: &'a [&'a str],
    fenced: AtomicBool,
}

impl Guard<'_> {
    /// Check terminal evidence only, including between commands. This never
    /// grants access. A bad clock, incomplete ACL or stale
    /// healthy snapshot cannot erase a matching terminal observation.
    pub fn observe(&self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::Fenced);
        }
        if live.revoked || live.frozen {
            self.fenced.store(true, Ordering::Release);
            return Err(Error::Fenced);
        }
        Ok(())
    }

    /// An empty batch grants no continuation and holds no quota.
    pub fn start(&self) -> Batch<'_> {
        Batch {
            reservation: Reservation {
                guard: self,
                totals: Totals::default(),
            },
            counts: [0; MAX_FLAGS],
            last_now: 0,
        }
    }
}

/// Keep alive through commit or rollback. Dropping a batch, an incomplete
/// literal or this receipt releases exactly this command's local charges.
#[must_use]
pub struct Reservation<'a> {
    guard: &'a Guard<'a>,
    totals: Totals,
}

impl Reservation<'_> {
    pub fn totals(&self) -> Totals {
        self.totals
    }

    // Zero additional bytes means recheck, never a zero-length admission.
    fn check_quota(&mut self, access: Access<'_>, additional: u64) -> Result<(), Error> {
        let budget = self.guard.budget;
        let mailbox = self.guard.binding.folder.key.mailbox_id;
        let base = access
            .used_bytes
            .checked_add(access.reserved_bytes)
            .and_then(|used| used.checked_add(additional))
            .ok_or(Error::Overflow)?;
        let mut usage = budget.usage.lock().map_err(|_| Error::Unavailable)?;
        if self.guard.fenced.load(Ordering::Acquire) {
            return Err(Error::Fenced);
        }
        let pending = usage.by_mailbox.get(&mailbox).copied().unwrap_or_default();
        let projected = base.checked_add(pending).ok_or(Error::Overflow)?;
        if projected > access.quota_bytes {
            return Err(Error::OverQuota);
        }
        if additional == 0 {
            return Ok(());
        }
        let active = add_message(usage.active, additional)?;
        if active.messages > budget.policy.max_tenant_messages
            || active.bytes > budget.policy.max_tenant_bytes
        {
            return Err(Error::TenantLimit);
        }
        let totals = add_message(self.totals, additional)?;
        if let Some(bytes) = usage.by_mailbox.get_mut(&mailbox) {
            *bytes = bytes.checked_add(additional).ok_or(Error::Overflow)?;
        } else {
            usage
                .by_mailbox
                .try_reserve(1)
                .map_err(|_| Error::Unavailable)?;
            usage.by_mailbox.insert(mailbox, additional);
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
        let mailbox = self.guard.binding.folder.key.mailbox_id;
        let Ok(mut usage) = self.guard.budget.usage.lock() else {
            return;
        };
        let (Some(messages), Some(bytes), Some(pending)) = (
            usage.active.messages.checked_sub(self.totals.messages),
            usage.active.bytes.checked_sub(self.totals.bytes),
            usage.by_mailbox.get_mut(&mailbox),
        ) else {
            return;
        };
        let Some(left) = pending.checked_sub(self.totals.bytes) else {
            return;
        };
        if left == 0 {
            usage.by_mailbox.remove(&mailbox);
        } else {
            *pending = left;
        }
        usage.active = Totals { messages, bytes };
    }
}

fn add_message(total: Totals, bytes: u64) -> Result<Totals, Error> {
    Ok(Totals {
        messages: total.messages.checked_add(1).ok_or(Error::Overflow)?,
        bytes: total.bytes.checked_add(bytes).ok_or(Error::Overflow)?,
    })
}

pub(crate) fn literal_size(marker: &str) -> Result<u64, Error> {
    let digits = marker
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(Error::InvalidMarker)?;
    if digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidMarker);
    }
    let size = digits.parse::<u32>().map_err(|_| Error::InvalidMarker)?;
    if size == 0 {
        return Err(Error::InvalidMarker);
    }
    Ok(u64::from(size))
}

/// Consuming transitions prevent a failed MULTIAPPEND from committing a prefix.
pub struct Batch<'a> {
    reservation: Reservation<'a>,
    counts: [usize; MAX_FLAGS],
    last_now: i64,
}

pub struct Pending<'a> {
    batch: Batch<'a>,
    bytes: usize,
    deadline: i64,
}

impl<'a> Batch<'a> {
    fn check<'s>(&self, live: Snapshot<'s>, now: i64) -> Result<Access<'s>, Error> {
        let guard = self.reservation.guard;
        guard.observe(live)?;
        if now < 0 || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        let access = live.access.ok_or(Error::AccessDenied)?;
        if !access.eligible
            || access.read_only
            || !access.rights.allows(Permission::Lookup)
            || !access.rights.allows(Permission::Read)
            || !access.rights.allows(Permission::Insert)
        {
            return Err(Error::AccessDenied);
        }
        // A later literal must not keep an earlier flag after a rights change.
        for (&count, flag) in self.counts.iter().zip(guard.allowed_flags) {
            if count != 0 {
                authorize_flags(guard.binding.folder, access.rights, &[*flag])?;
            }
        }
        Ok(access)
    }

    fn charge_flags(&mut self, rights: &EffectiveRights, requested: &[&str]) -> Result<(), Error> {
        let guard = self.reservation.guard;
        let policy = guard.budget.policy;
        // STORE's ASCII atom grammar excludes controls, bidi, fillers and
        // variation selectors. It also protects system flag storage aliases.
        authorize_flags(guard.binding.folder, rights, requested)?;
        let mut keywords = 0usize;
        for flag in requested {
            let index = guard
                .allowed_flags
                .iter()
                .position(|f| f.eq_ignore_ascii_case(flag))
                .ok_or(Error::InvalidFlag)?;
            let count = self.counts.get_mut(index).ok_or(Error::InvalidFlag)?;
            *count = count.checked_add(1).ok_or(Error::Overflow)?;
            if !flag.starts_with('\\') {
                keywords = keywords.checked_add(1).ok_or(Error::Overflow)?;
                if keywords > policy.max_keywords_per_message
                    || flag.len() > policy.max_keyword_bytes
                    || *count > policy.max_messages_per_keyword
                {
                    return Err(Error::KeywordLimit);
                }
            }
        }
        Ok(())
    }

    /// Pass the exact marker without the verified CRLF. Use monotonic seconds.
    /// Send a continuation only after this returns a pending literal.
    pub fn begin_literal(
        mut self,
        live: Snapshot<'_>,
        now: i64,
        marker: &str,
        flags: &[&str],
    ) -> Result<Pending<'a>, Error> {
        let access = self.check(live, now)?;
        let timeout =
            i64::try_from(crate::conn::READ_TIMEOUT.as_secs()).map_err(|_| Error::Overflow)?;
        let deadline = now.checked_add(timeout).ok_or(Error::Overflow)?;
        let policy = self.reservation.guard.budget.policy;
        let size = literal_size(marker)?;
        if size > policy.max_literal_bytes {
            return Err(Error::LiteralLimit);
        }
        let next = add_message(self.reservation.totals, size)?;
        if next.messages > policy.max_messages {
            return Err(Error::CountLimit);
        }
        if next.bytes > policy.max_batch_bytes {
            return Err(Error::BatchLimit);
        }
        let bytes = usize::try_from(size).map_err(|_| Error::Overflow)?;
        self.charge_flags(access.rights, flags)?;
        self.reservation.check_quota(access, size)?;
        self.last_now = now;
        Ok(Pending {
            batch: self,
            bytes,
            deadline,
        })
    }

    /// Call after verifying the command terminator, with fresh evidence.
    pub fn finish(mut self, live: Snapshot<'_>, now: i64) -> Result<Reservation<'a>, Error> {
        let access = self.check(live, now)?;
        if self.reservation.totals.messages == 0 {
            return Err(Error::CountLimit);
        }
        self.reservation.check_quota(access, 0)?;
        Ok(self.reservation)
    }
}

fn authorize_flags(
    folder: Folder,
    rights: &EffectiveRights,
    requested: &[&str],
) -> Result<(), Error> {
    flags::Snapshot {
        folder,
        rights,
        read_only: false,
        immutable_keywords: &[],
    }
    .authorize_store(folder, &[], Operation::Add, requested)
    .map_err(|e| match e {
        flags::Error::AccessDenied => Error::AccessDenied,
        _ => Error::InvalidFlag,
    })
}

impl<'a> Pending<'a> {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Exactly the staged message octets, excluding the command terminator.
    pub fn accept(
        mut self,
        live: Snapshot<'_>,
        now: i64,
        message: &[u8],
    ) -> Result<Batch<'a>, Error> {
        let access = self.batch.check(live, now)?;
        if now >= self.deadline {
            return Err(Error::InvalidTime);
        }
        if message.len() != self.bytes {
            return Err(Error::InvalidMessage);
        }
        validate_message(message)?;
        self.batch.reservation.check_quota(access, 0)?;
        self.batch.last_now = now;
        Ok(self.batch)
    }
}

fn validate_message(message: &[u8]) -> Result<(), Error> {
    // Match the listener's UTF-8 storage contract for the entire literal.
    let text = std::str::from_utf8(message).map_err(|_| Error::InvalidMessage)?;
    if message.contains(&0) {
        return Err(Error::InvalidMessage);
    }
    // Match the MIME header guard's physical line and aggregate wire limits.
    let mut remaining = 256 * 1024usize;
    let mut have_field = false;
    for wire in text.split_inclusive('\n') {
        if wire == "\r\n" && have_field {
            return Ok(());
        }
        remaining = remaining
            .checked_sub(wire.len())
            .ok_or(Error::InvalidMessage)?;
        let line = wire.strip_suffix("\r\n").ok_or(Error::InvalidMessage)?;
        if line.len() > 998 || line.chars().any(forbidden_header_char) {
            return Err(Error::InvalidMessage);
        }
        if line.starts_with([' ', '\t']) {
            if !have_field || line.trim().is_empty() {
                return Err(Error::InvalidMessage);
            }
        } else {
            let (name, _) = line.split_once(':').ok_or(Error::InvalidMessage)?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::InvalidMessage);
            }
            have_field = true;
        }
    }
    Err(Error::InvalidMessage)
}

// Keep aligned with the MIME unfolded-value checks. HTAB is legal here.
fn forbidden_header_char(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TARGET: Binding = Binding {
        folder: Folder {
            tenant_id: 1,
            key: FolderKey {
                user_id: 2,
                mailbox_id: 3,
                tag_id: 4,
            },
        },
        generation: Generation(5),
    };
    const MESSAGE: &[u8] = b"X:\ta\r\n\r\n";
    const FLAGS: &[&str] = &[r"\Seen", r"\Deleted", "Red", "Blue", "Green"];

    fn bind(budget: &TenantBudget, binding: Binding) -> Result<Guard<'_>, Error> {
        budget.bind_verified(
            ActorId::new(2).unwrap(),
            MailboxId::new(3).unwrap(),
            binding,
            FLAGS,
        )
    }

    fn live(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            binding: TARGET,
            revoked: false,
            frozen: false,
            access: Some(Access {
                rights,
                eligible: true,
                read_only: false,
                used_bytes: 10,
                reserved_bytes: 2,
                quota_bytes: 28,
            }),
        }
    }

    fn append<'a>(
        batch: Batch<'a>,
        live: Snapshot<'_>,
        flags: &[&str],
    ) -> Result<Batch<'a>, Error> {
        let pending = batch.begin_literal(live, 0, "{8}", flags)?;
        assert_eq!(pending.bytes(), MESSAGE.len());
        pending.accept(live, 0, MESSAGE)
    }

    fn released(budget: &TenantBudget) {
        let usage = budget.usage.lock().unwrap();
        assert_eq!(usage.active, Totals::default());
        assert!(usage.by_mailbox.is_empty());
    }

    #[test]
    fn direct_actor_and_exact_scope_are_required() -> Result<(), Error> {
        let actor = ActorId::new(2).unwrap();
        for (guest, impersonator, agent) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, agent),
                Err(Error::AccessDenied)
            );
        }
        let budget = TenantBudget::new(1, Policy::default())?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        for i in 0..6 {
            let mut binding = TARGET;
            match i {
                0 => binding.generation = Generation(0),
                1 => binding.generation = Generation(6),
                2 => binding.folder.tenant_id = 2,
                3 => binding.folder.key.user_id = 3,
                4 => binding.folder.key.mailbox_id = 4,
                _ => binding.folder.key.tag_id = 0,
            }
            if i != 1 {
                assert_eq!(bind(&budget, binding).err(), Some(Error::AccessDenied));
            }
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..live
            };
            assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
        }
        drop(append(guard.start(), live, &[])?);
        released(&budget);
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_time_acl_content_and_empty_batch_checks() -> Result<(), Error> {
        let budget = TenantBudget::new(1, Policy::default())?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        for revoked in [true, false] {
            let terminal = Snapshot {
                revoked,
                frozen: !revoked,
                access: None,
                ..live
            };
            let guard = bind(&budget, TARGET)?;
            let pending = guard.start().begin_literal(live, 0, "{8}", &[])?;
            assert_eq!(pending.accept(terminal, -1, &[]).err(), Some(Error::Fenced));
            assert_eq!(guard.start().finish(live, -1).err(), Some(Error::Fenced));
            assert_eq!(append(guard.start(), live, &[]).err(), Some(Error::Fenced));
            released(&budget);
            let fresh = bind(&budget, TARGET)?;
            assert_eq!(
                fresh
                    .start()
                    .begin_literal(terminal, i64::MAX, "", &[])
                    .err(),
                Some(Error::Fenced)
            );
            assert_eq!(fresh.observe(live), Err(Error::Fenced));
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_policy_without_clamping() {
        let p = Policy::default();
        assert_eq!(TenantBudget::new(0, p).err(), Some(Error::AccessDenied));
        for policy in [
            Policy {
                max_literal_bytes: 0,
                ..p
            },
            Policy {
                max_literal_bytes: MAX_LITERAL_BYTES + 1,
                ..p
            },
            Policy {
                max_batch_bytes: MAX_LITERAL_BYTES - 1,
                ..p
            },
            Policy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..p
            },
            Policy {
                max_messages: 0,
                ..p
            },
            Policy {
                max_messages: MAX_MESSAGES + 1,
                ..p
            },
            Policy {
                max_keywords_per_message: MAX_FLAGS + 1,
                ..p
            },
            Policy {
                max_keyword_bytes: MAX_FLAG_BYTES + 1,
                ..p
            },
            Policy {
                max_messages_per_keyword: 0,
                ..p
            },
            Policy {
                max_tenant_bytes: MAX_TENANT_BYTES + 1,
                ..p
            },
            Policy {
                max_tenant_messages: MAX_TENANT_LITERALS + 1,
                ..p
            },
        ] {
            assert_eq!(
                TenantBudget::new(1, policy).err(),
                Some(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn markers_are_bounded_unsigned_synchronizing_numbers() {
        for marker in [
            "",
            "8",
            "{",
            "{}",
            "{0}",
            "{000}",
            "{+8}",
            "{-8}",
            "{8+}",
            "~{8}",
            "{8}\r\n",
            "{ 8}",
            "{8 }",
            "{８}",
            "{8}{8}",
            "{4294967296}",
            "{00000000008}",
        ] {
            assert_eq!(literal_size(marker), Err(Error::InvalidMarker));
        }
        assert_eq!(literal_size("{0000000008}"), Ok(8));
        assert_eq!(literal_size("{50000000}"), Ok(MAX_LITERAL_BYTES));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_0000_0062),
            ..ProptestConfig::default()
        })]

        #[test]
        fn marker_acceptance_matches_unsigned_wire_grammar(
            marker in prop_oneof![".{0,32}", "\\{[0-9]{0,14}\\+?\\}"],
        ) {
            let expected = marker.strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .filter(|s| (1..=10).contains(&s.len()) && !s.starts_with('+'))
                .and_then(|s| s.parse::<std::num::NonZeroU32>().ok())
                .map(|n| u64::from(n.get()));
            prop_assert_eq!(literal_size(&marker).ok(), expected);
        }
    }

    #[test]
    fn incomplete_access_and_malformed_allowlists_fail_closed() -> Result<(), Error> {
        let budget = TenantBudget::new(1, Policy::default())?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        let access = live.access.unwrap();
        let no_insert = evaluate(DelegateRole::Owner.grant(), "-i");
        for access in [
            None,
            Some(Access {
                eligible: false,
                ..access
            }),
            Some(Access {
                read_only: true,
                ..access
            }),
            Some(Access {
                rights: &no_insert,
                ..access
            }),
        ] {
            let denied = Snapshot { access, ..live };
            assert_eq!(
                append(guard.start(), denied, &[]).err(),
                Some(Error::AccessDenied)
            );
        }
        for flags in [
            &["a", "A"][..],
            &["\u{115f}"],
            &["x\ny"],
            &["x"; MAX_FLAGS + 1],
        ] {
            let result = budget.bind_verified(
                ActorId::new(2).unwrap(),
                MailboxId::new(3).unwrap(),
                TARGET,
                flags,
            );
            assert_eq!(result.err(), Some(Error::InvalidPolicy));
        }
        released(&budget);
        Ok(())
    }

    #[test]
    fn exact_limits_and_quota_are_inclusive_and_no_prefix_survives() -> Result<(), Error> {
        let p = Policy {
            max_literal_bytes: 8,
            max_batch_bytes: 16,
            max_messages: 2,
            ..Policy::default()
        };
        let budget = TenantBudget::new(1, p)?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        assert_eq!(guard.start().finish(live, 0).err(), Some(Error::CountLimit));
        assert_eq!(
            guard.start().begin_literal(live, 0, "{9}", &[]).err(),
            Some(Error::LiteralLimit)
        );
        let pair = || append(append(guard.start(), live, &[])?, live, &[]);
        let held = pair()?.finish(live, 0)?;
        assert_eq!(
            held.totals(),
            Totals {
                messages: 2,
                bytes: 16
            }
        );
        assert_eq!(
            append(guard.start(), live, &[]).err(),
            Some(Error::OverQuota)
        );
        drop(held);
        assert_eq!(append(pair()?, live, &[]).err(), Some(Error::CountLimit));
        released(&budget);

        let budget = TenantBudget::new(
            1,
            Policy {
                max_batch_bytes: 15,
                ..p
            },
        )?;
        let guard = bind(&budget, TARGET)?;
        let first = append(guard.start(), live, &[])?;
        assert_eq!(append(first, live, &[]).err(), Some(Error::BatchLimit));
        released(&budget);
        Ok(())
    }

    #[test]
    fn quota_is_shared_across_tags_and_tenant_capacity_across_mailboxes() -> Result<(), Error> {
        let budget = TenantBudget::new(
            1,
            Policy {
                max_literal_bytes: 16,
                max_batch_bytes: 16,
                max_messages: 2,
                max_tenant_bytes: 16,
                max_tenant_messages: 2,
                ..Policy::default()
            },
        )?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        let guard = bind(&budget, TARGET)?;
        let first = guard.start().begin_literal(live, 0, "{8}", &[])?;
        let mut other = live;
        other.binding.folder.key.tag_id = 9;
        let tag = bind(&budget, other.binding)?;
        assert_eq!(
            tag.start().begin_literal(other, 0, "{9}", &[]).err(),
            Some(Error::OverQuota)
        );
        other.binding.folder.key.mailbox_id = 10;
        let second = budget.bind_verified(
            ActorId::new(2).unwrap(),
            MailboxId::new(10).unwrap(),
            other.binding,
            FLAGS,
        )?;
        assert_eq!(
            second.start().begin_literal(other, 0, "{9}", &[]).err(),
            Some(Error::TenantLimit)
        );
        let pending = second.start().begin_literal(other, 0, "{7}", &[])?;
        assert_eq!(
            guard.start().begin_literal(live, 0, "{1}", &[]).err(),
            Some(Error::TenantLimit)
        );
        drop(first);
        drop(pending);
        released(&budget);
        Ok(())
    }

    #[test]
    fn time_overflow_and_late_quota_changes_abort() -> Result<(), Error> {
        let budget = TenantBudget::new(1, Policy::default())?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        let begin = |now| guard.start().begin_literal(live, now, "{8}", &[]);
        assert_eq!(begin(-1).err(), Some(Error::InvalidTime));
        assert_eq!(begin(i64::MAX).err(), Some(Error::Overflow));
        assert_eq!(
            begin(1)?.accept(live, 0, MESSAGE).err(),
            Some(Error::InvalidTime)
        );
        let pending = begin(0)?;
        let deadline = pending.deadline;
        assert_eq!(
            pending.accept(live, deadline, MESSAGE).err(),
            Some(Error::InvalidTime)
        );
        for (used_bytes, error) in [(19, Error::OverQuota), (u64::MAX, Error::Overflow)] {
            let mut changed = live;
            changed.access.as_mut().unwrap().used_bytes = used_bytes;
            let batch = append(guard.start(), live, &[])?;
            assert_eq!(batch.finish(changed, 1).err(), Some(error));
            released(&budget);
        }
        Ok(())
    }

    #[test]
    fn flags_are_authorized_counted_case_insensitively_and_rechecked() -> Result<(), Error> {
        let budget = TenantBudget::new(
            1,
            Policy {
                max_keywords_per_message: 1,
                max_keyword_bytes: 4,
                max_messages_per_keyword: 1,
                ..Policy::default()
            },
        )?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let no_seen = evaluate(DelegateRole::Owner.grant(), "-s");
        let reduced = live(&no_seen);
        let live = live(&rights);
        let first = || append(guard.start(), live, &[r"\Seen", "Red"]);
        drop(append(first()?, live, &[r"\seen", "Blue"])?.finish(live, 1)?);
        assert_eq!(first()?.finish(reduced, 1).err(), Some(Error::AccessDenied));
        assert_eq!(
            append(first()?, reduced, &[]).err(),
            Some(Error::AccessDenied)
        );
        assert_eq!(
            append(first()?, live, &["RED"]).err(),
            Some(Error::KeywordLimit)
        );
        for flags in [&["Red", "Blue"][..], &["Green"]] {
            assert_eq!(
                append(guard.start(), live, flags).err(),
                Some(Error::KeywordLimit)
            );
        }
        for flags in [
            &["Red", "red"][..],
            &["other"],
            &[r"\Recent"],
            &["$seen"],
            &[""],
        ] {
            assert_eq!(
                append(guard.start(), live, flags).err(),
                Some(Error::InvalidFlag)
            );
        }
        released(&budget);
        Ok(())
    }

    #[test]
    fn reject_hidden_text_in_keywords_and_headers_but_allow_header_tabs() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                authorize_flags(TARGET.folder, &rights, &[&format!("a{c}b")]),
                Err(Error::InvalidFlag)
            );
            let message = format!("Subject: a{c}b\r\n\r\n");
            assert_eq!(
                validate_message(message.as_bytes()),
                Err(Error::InvalidMessage)
            );
        }
        assert_eq!(
            authorize_flags(TARGET.folder, &rights, &["a\tb"]),
            Err(Error::InvalidFlag)
        );
        assert_eq!(
            validate_message("Subject: a\tb\r\n\t中文\r\n\r\nbody".as_bytes()),
            Ok(())
        );
    }

    #[test]
    fn invalid_content_or_wrong_length_releases_the_whole_command() -> Result<(), Error> {
        let budget = TenantBudget::new(1, Policy::default())?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let live = live(&rights);
        for message in [
            &b"X:a\r\n\r\n"[..],
            b"X:abc\r\n\r\n",
            b"X:\xffa\r\n\r\n",
            b"X:\0a\r\n\r\n",
            b"X:a\r\n\r\n\0",
            b"X:a\r\n\r\n\xff",
            b"X:\na\r\n\r\n",
            b"X:ab\r\nzz",
        ] {
            let pending = append(guard.start(), live, &[])?.begin_literal(live, 0, "{8}", &[])?;
            assert_eq!(
                pending.accept(live, 1, message).err(),
                Some(Error::InvalidMessage)
            );
            released(&budget);
        }
        Ok(())
    }

    #[test]
    fn foreign_binding_still_returns_access_denied_after_fenced() -> Result<(), Error> {
        let budget = TenantBudget::new(1, Policy::default())?;
        let guard = bind(&budget, TARGET)?;
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let revoked = Snapshot {
            revoked: true,
            ..live(&rights)
        };
        assert_eq!(guard.observe(revoked), Err(Error::Fenced));
        let mut foreign = live(&rights);
        foreign.binding.folder.tenant_id = 999;
        assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
        Ok(())
    }
}
