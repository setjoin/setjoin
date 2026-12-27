//! RFC 3501 APPEND and RFC 3502 MULTIAPPEND admission for a complete,
//! privately staged command. Apply transport bounds before reading literals.
//! Use one budget per mailbox across sessions, one guard per binding, and
//! monotonic seconds. Serialize lifecycle observations with admission and
//! commit. Hold the reservation through commit or rollback. Recheck authority
//! and durable quota under the mailbox lock and write all messages together.
//! Discard staged data on every failure. Only generic refusals go on the wire.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::appendlimit_guard::Totals;
use crate::flag_mutation_acl_guard::{self as flags, Operation};
use crate::idle_notify::FolderKey;
pub use crate::imap_search_cost_budget_guard::{Authority, Binding, Terminal};
use crate::multiappend_batch_plan::{MAX_BATCH_BYTES, MAX_LITERAL_BYTES, MAX_MESSAGES};
use crate::notify_event_guard::Folder;
use crate::shared_namespace::{Grant, Permission};
use crate::special_use_mapper::MAX_NAME_BYTES;
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::sync::Mutex;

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
    InvalidMailbox,
    InvalidFlag,
    InvalidLiteral,
    InvalidDigest,
    CountLimit,
    LiteralLimit,
    BatchLimit,
    OverQuota,
    Overflow,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_items: usize,
    pub max_literal_bytes: u64,
    pub max_bytes: u64,
    /// Nonempty set of permitted flag categories. A mixed list needs both
    /// SYSTEM and KEYWORD. UNFLAGGED permits a message without any flags.
    pub flag_mask: u8,
}

impl Policy {
    pub const UNFLAGGED: u8 = 1;
    pub const SYSTEM: u8 = 2;
    pub const KEYWORD: u8 = 4;
    pub const MAX: Self = Self {
        max_items: MAX_MESSAGES,
        max_literal_bytes: MAX_LITERAL_BYTES,
        max_bytes: MAX_BATCH_BYTES,
        flag_mask: Self::UNFLAGGED | Self::SYSTEM | Self::KEYWORD,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_items).contains(&self.max_items)
            || !(1..=ceiling.max_literal_bytes).contains(&self.max_literal_bytes)
            || !(self.max_literal_bytes..=ceiling.max_bytes).contains(&self.max_bytes)
            || self.flag_mask == 0
            || self.flag_mask & !ceiling.flag_mask != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            max_items: self.max_items.min(live.max_items),
            max_literal_bytes: self.max_literal_bytes.min(live.max_literal_bytes),
            max_bytes: self.max_bytes.min(live.max_bytes),
            flag_mask: self.flag_mask & live.flag_mask,
        };
        next.validate(self)?;
        Ok(next)
    }
}

/// Trusted lifecycle evidence. Missing access never grants a write.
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
    pub policy: Policy,
    pub access: Option<Access<'a>>,
}

/// Current resolved destination and effective rights after negative ACLs.
/// Include all external reservations, excluding this shared budget.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub mailbox: &'a str,
    pub tag_id: i64,
    pub rights: &'a EffectiveRights,
    pub eligible: bool,
    pub read_only: bool,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub quota_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Literal<'a> {
    /// Synchronizing {n} token without its framing CRLF.
    pub marker: &'a str,
    pub flags: &'a [&'a str],
    /// Exact message octets, excluding the command terminator.
    pub message: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of a unique server-issued command ID, stable across retries.
    pub command_digest: [u8; 32],
    pub mailbox: &'a str,
    pub literals: &'a [Literal<'a>],
}

fn require_direct_user(auth: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    let Authority { user, mailbox, .. } = auth;
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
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
        binding.tenant_id,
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

// Both authorization catalogs are private. Test parity with PERM_CLASSES.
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

pub struct MailboxBudget {
    tenant_id: i64,
    mailbox_id: i64,
    ledger: Mutex<Ledger>,
}

#[derive(Default)]
struct Ledger {
    last_now: i64,
    entries: Vec<Entry>,
}

struct Entry {
    binding: Binding,
    digest: Digest,
    expires: i64,
    /// Zero on release. An active charge survives replay expiry.
    bytes: u64,
}

#[must_use]
pub struct Reservation<'a> {
    budget: &'a MailboxBudget,
    binding: Binding,
    digest: Digest,
    totals: Totals,
}

impl Reservation<'_> {
    pub fn totals(&self) -> Totals {
        self.totals
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut ledger) = self.budget.ledger.lock() {
            if let Some(entry) = ledger
                .entries
                .iter_mut()
                .find(|entry| entry.binding == self.binding && entry.digest == self.digest)
            {
                entry.bytes = 0;
            }
        }
    }
}

impl MailboxBudget {
    pub fn new(tenant_id: i64, mailbox_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 || mailbox_id <= 0 {
            return Err(Denial::AccessDenied);
        }
        Ok(Self {
            tenant_id,
            mailbox_id,
            ledger: Mutex::default(),
        })
    }

    pub fn bind(
        &self,
        binding: Binding,
        auth: &Authority<'_>,
        ceiling: Policy,
    ) -> Result<Guard<'_>, Denial> {
        authorize(auth, binding)?;
        self.bind_verified(binding, ceiling)
    }

    fn bind_verified(&self, binding: Binding, ceiling: Policy) -> Result<Guard<'_>, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.mailbox_id != self.mailbox_id
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Guard {
            budget: self,
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    fn reserve(&self, entry: Entry, access: Access<'_>, now: i64) -> Result<(), Denial> {
        let mut ledger = self.ledger.lock().map_err(|_| Denial::Capacity)?;
        if now < ledger.last_now {
            return Err(Denial::InvalidTime);
        }
        let mut projected = access
            .used_bytes
            .checked_add(access.reserved_bytes)
            .and_then(|n| n.checked_add(entry.bytes))
            .ok_or(Denial::Overflow)?;
        for other in &ledger.entries {
            if (other.bytes != 0 || other.expires > now)
                && other.binding == entry.binding
                && other.digest == entry.digest
            {
                return Err(Denial::Replay);
            }
            projected = projected.checked_add(other.bytes).ok_or(Denial::Overflow)?;
        }
        if projected > access.quota_bytes {
            return Err(Denial::OverQuota);
        }
        // Reclaim only released receipts. Nothing can evict a live reservation.
        ledger.entries.retain(|e| e.bytes != 0 || e.expires > now);
        if ledger.entries.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        ledger
            .entries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        ledger.entries.push(entry);
        ledger.last_now = now;
        Ok(())
    }
}

pub struct Guard<'a> {
    budget: &'a MailboxBudget,
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Terminal>,
    last_now: i64,
}

impl<'a> Guard<'a> {
    /// Supply trusted terminal evidence even between commands and when
    /// authority, policy or time is unavailable. Success grants no access.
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
        } else if live.revoked
            || live
                .access
                .is_some_and(|a| matches!(a.rights.as_grant(), Grant::Revoked))
        {
            Some(Terminal::Revoked)
        } else {
            live.disabled.then_some(Terminal::Disabled)
        };
        self.terminal = self.terminal.max(reason);
        self.terminal
            .map_or(Ok(()), |why| Err(Denial::Terminal(why)))
    }

    pub fn admit(
        &mut self,
        auth: &Authority<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Reservation<'a>, Denial> {
        self.check(live, request, now, || authorize(auth, request.binding))
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Reservation<'a>, Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        let access = live.access.ok_or(Denial::AccessDenied)?;
        if !access.eligible
            || access.read_only
            || access.tag_id <= 0
            || !access.rights.allows(Permission::Lookup)
            || !access.rights.allows(Permission::Read)
            || !access.rights.allows(Permission::Insert)
        {
            return Err(Denial::AccessDenied);
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        let expires = now.checked_add(REPLAY_SECONDS).ok_or(Denial::InvalidTime)?;
        // Reject evidence older than another session's last reservation
        // before tightening. Release the mutex while scanning the messages.
        // reserve checks again under lock in case another session advanced.
        let watermark = self
            .budget
            .ledger
            .lock()
            .map_err(|_| Denial::Capacity)?
            .last_now;
        if now < 0 || now < self.last_now || now < watermark {
            return Err(Denial::InvalidTime);
        }
        // A valid tightening survives a rejected command. Invalid evidence
        // cannot change the floor, clock or any replay entry.
        self.held_floor = floor;
        self.last_now = now;
        let digest = Digest::new(request.command_digest.into());
        if digest == Digest::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        let totals = measure(request, access, floor)?;
        self.budget.reserve(
            Entry {
                binding: self.binding,
                digest: digest.clone(),
                expires,
                bytes: totals.bytes,
            },
            access,
            now,
        )?;
        Ok(Reservation {
            budget: self.budget,
            binding: self.binding,
            digest,
            totals,
        })
    }
}

fn measure(request: Request<'_>, access: Access<'_>, policy: Policy) -> Result<Totals, Denial> {
    let name = request.mailbox;
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name.trim() != name
        || name.chars().any(forbidden_name_char)
        || (name != access.mailbox
            && !(name.eq_ignore_ascii_case("INBOX")
                && access.mailbox.eq_ignore_ascii_case("INBOX")))
    {
        return Err(Denial::InvalidMailbox);
    }
    let messages = request.literals.len();
    if !(1..=policy.max_items).contains(&messages) {
        return Err(Denial::CountLimit);
    }
    let folder = Folder {
        tenant_id: request.binding.tenant_id,
        key: FolderKey {
            user_id: request.binding.user_id,
            mailbox_id: request.binding.mailbox_id,
            tag_id: access.tag_id,
        },
    };
    let acl = flags::Snapshot {
        folder,
        rights: access.rights,
        read_only: access.read_only,
        immutable_keywords: &[],
    };
    let mut bytes = 0u64;
    for literal in request.literals {
        let declared = literal_size(literal.marker)?;
        if declared > policy.max_literal_bytes {
            return Err(Denial::LiteralLimit);
        }
        if u64::try_from(literal.message.len()) != Ok(declared) {
            return Err(Denial::InvalidLiteral);
        }
        bytes = bytes.checked_add(declared).ok_or(Denial::Overflow)?;
        if bytes > policy.max_bytes {
            return Err(Denial::BatchLimit);
        }
        // The shared validator bounds the list and each ASCII atom, rejects
        // duplicates and storage aliases, and checks s/w/t independently.
        acl.authorize_store(folder, &[], Operation::Add, literal.flags)
            .map_err(|e| match e {
                flags::Error::AccessDenied => Denial::AccessDenied,
                _ => Denial::InvalidFlag,
            })?;
        let mut required = if literal.flags.is_empty() {
            Policy::UNFLAGGED
        } else {
            0
        };
        for flag in literal.flags {
            required |= if flag.starts_with('\\') {
                Policy::SYSTEM
            } else {
                Policy::KEYWORD
            };
        }
        if required & !policy.flag_mask != 0 {
            return Err(Denial::InvalidFlag);
        }
        validate_message(literal.message)?;
    }
    Ok(Totals { messages, bytes })
}

fn literal_size(marker: &str) -> Result<u64, Denial> {
    let digits = marker
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(Denial::InvalidLiteral)?;
    if !(1..=10).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidLiteral);
    }
    // A zero-length literal cancels the entire MULTIAPPEND.
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| *n != 0)
        .map(u64::from)
        .ok_or(Denial::InvalidLiteral)
}

fn validate_message(message: &[u8]) -> Result<(), Denial> {
    // Reject noncanonical line endings instead of silently changing the
    // reserved octet count. Never pair a trailing CR with the next literal.
    std::str::from_utf8(message).map_err(|_| Denial::InvalidLiteral)?;
    let mut bytes = message.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            0 | b'\n' => return Err(Denial::InvalidLiteral),
            b'\r' if bytes.next() != Some(&b'\n') => return Err(Denial::InvalidLiteral),
            _ => {}
        }
    }
    Ok(())
}

fn forbidden_name_char(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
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

    const KEY: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const ITEM: Literal<'static> = Literal {
        marker: "{8}",
        flags: &[r"\Seen", "blue"],
        message: b"X: y\r\n\r\n",
    };
    const SINGLE: Request<'static> = Request {
        binding: KEY,
        command_digest: [1; 32],
        mailbox: "INBOX",
        literals: &[ITEM],
    };
    const MULTI: Request<'static> = Request {
        literals: &[ITEM, ITEM],
        ..SINGLE
    };

    fn live(rights: &EffectiveRights) -> Live<'_> {
        Live {
            binding: KEY,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Policy::MAX,
            access: Some(Access {
                mailbox: "Inbox",
                tag_id: 5,
                rights,
                eligible: true,
                read_only: false,
                used_bytes: 7,
                reserved_bytes: 1,
                quota_bytes: 24,
            }),
        }
    }

    fn owner() -> EffectiveRights {
        evaluate(DelegateRole::Owner.grant(), "")
    }

    fn guard(budget: &MailboxBudget) -> Guard<'_> {
        budget.bind_verified(KEY, Policy::MAX).unwrap()
    }

    fn attempt(
        g: &mut Guard<'_>,
        live: Live<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<Totals, Denial> {
        g.check(live, req, now, || Ok(())).map(|r| r.totals())
    }

    #[test]
    fn exact_binding_precedes_latch_reads_and_writes() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut event = live(&rights);
        event.legal_hold = true;
        for binding in [
            Binding {
                tenant_id: 2,
                ..KEY
            },
            Binding {
                mailbox_id: 1,
                ..KEY
            },
            Binding { user_id: 0, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert!(matches!(
                budget.bind_verified(binding, Policy::MAX),
                Err(Denial::AccessDenied)
            ));
            let foreign = Request { binding, ..SINGLE };
            assert_eq!(
                attempt(&mut g, event, foreign, -1),
                Err(Denial::AccessDenied)
            );
            assert_eq!(
                g.observe(Live { binding, ..event }),
                Err(Denial::AccessDenied)
            );
            assert_eq!(g.terminal, None);
        }
        let foreign = Binding { user_id: 4, ..KEY };
        assert_eq!(g.observe(event), Err(Denial::Terminal(Terminal::LegalHold)));
        assert_eq!(
            attempt(
                &mut g,
                event,
                Request {
                    binding: foreign,
                    ..SINGLE
                },
                -1
            ),
            Err(Denial::AccessDenied)
        );
        assert_eq!(
            g.observe(Live {
                binding: foreign,
                ..event
            }),
            Err(Denial::AccessDenied)
        );
    }

    #[test]
    fn terminal_evidence_escalates_without_authority_policy_or_clock() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut event = live(&rights);
        event.access = None;
        event.policy.max_items = 0;
        event.disabled = true;
        for why in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            match why {
                Terminal::Disabled => event.disabled = true,
                Terminal::Revoked => event.revoked = true,
                Terminal::Compromised => event.compromised = true,
                Terminal::Locked => event.locked = true,
                Terminal::Immutable => event.immutable = true,
                Terminal::LegalHold => event.legal_hold = true,
            }
            assert_eq!(
                g.check(event, SINGLE, i64::MAX, || Err(Denial::AccessDenied))
                    .err(),
                Some(Denial::Terminal(why))
            );
            assert_eq!(g.observe(live(&rights)), Err(Denial::Terminal(why)));
        }
        assert_eq!(
            guard(&budget).observe(live(&EffectiveRights::default())),
            Err(Denial::Terminal(Terminal::Revoked))
        );
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_untrusted_inputs() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut event = live(&rights);
        event.policy.max_bytes = 0;
        let bad = Request {
            literals: &[],
            ..SINGLE
        };
        for quarantined in [true, false] {
            event.quarantined = quarantined;
            assert_eq!(
                g.check(event, bad, -1, || Err(Denial::AccessDenied)).err(),
                Some(Denial::AccessDenied)
            );
        }
        event.quarantined = true;
        assert_eq!(attempt(&mut g, event, bad, -1), Err(Denial::Quarantined));
        for mask in ["-l", "-r", "-i"] {
            let rights = evaluate(DelegateRole::Owner.grant(), mask);
            assert_eq!(
                attempt(
                    &mut g,
                    Live {
                        quarantined: true,
                        ..live(&rights)
                    },
                    bad,
                    -1
                ),
                Err(Denial::AccessDenied)
            );
        }
        assert!(attempt(&mut g, live(&rights), SINGLE, 0).is_ok());
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_preserve_all_state() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut event = live(&rights);
        event.policy.flag_mask = Policy::SYSTEM | Policy::KEYWORD;
        attempt(&mut g, event, SINGLE, 1).unwrap();
        let floor = g.held_floor;
        for (mask, items, now, why) in [
            (Policy::UNFLAGGED, 1, 100, Denial::InvalidPolicy),
            (0, 1, 100, Denial::InvalidPolicy),
            (8, 1, 100, Denial::InvalidPolicy),
            (Policy::SYSTEM, 0, 100, Denial::InvalidPolicy),
            (Policy::SYSTEM, 1, i64::MAX, Denial::InvalidTime),
            (Policy::SYSTEM, 1, 0, Denial::InvalidTime),
            (Policy::SYSTEM, 1, -1, Denial::InvalidTime),
        ] {
            event.policy.flag_mask = mask;
            event.policy.max_items = items;
            assert_eq!(attempt(&mut g, event, MULTI, now), Err(why));
            assert!(g.held_floor == floor);
            assert_eq!(g.last_now, 1);
            assert_eq!(budget.ledger.lock().unwrap().entries.len(), 1);
        }
        assert_eq!(
            attempt(&mut g, live(&rights), SINGLE, 2),
            Err(Denial::Replay)
        );
        let next = Request {
            command_digest: [2; 32],
            ..MULTI
        };
        assert_eq!(attempt(&mut g, live(&rights), next, 2).unwrap().bytes, 16);
    }

    #[test]
    fn item_literal_batch_and_flag_caps_cannot_relax_after_a_denial() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        for (policy, why) in [
            (
                Policy {
                    max_items: 1,
                    ..Policy::MAX
                },
                Denial::CountLimit,
            ),
            (
                Policy {
                    max_literal_bytes: 7,
                    ..Policy::MAX
                },
                Denial::LiteralLimit,
            ),
            (
                Policy {
                    max_bytes: 15,
                    max_literal_bytes: 8,
                    ..Policy::MAX
                },
                Denial::BatchLimit,
            ),
            (
                Policy {
                    flag_mask: Policy::SYSTEM,
                    ..Policy::MAX
                },
                Denial::InvalidFlag,
            ),
        ] {
            let mut g = guard(&budget);
            assert_eq!(
                attempt(
                    &mut g,
                    Live {
                        policy,
                        ..live(&rights)
                    },
                    MULTI,
                    0
                ),
                Err(why)
            );
            assert_eq!(attempt(&mut g, live(&rights), MULTI, 1), Err(why));
            assert!(budget.ledger.lock().unwrap().entries.is_empty());
        }
    }

    #[test]
    fn stale_session_cannot_tighten_or_consume_a_replay_key() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        attempt(&mut guard(&budget), live(&rights), SINGLE, 10).unwrap();
        let mut stale = live(&rights);
        stale.policy.max_items = 1;
        let request = Request {
            command_digest: [2; 32],
            ..MULTI
        };
        assert_eq!(attempt(&mut g, stale, request, 9), Err(Denial::InvalidTime));
        assert!(g.held_floor == Policy::MAX);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            attempt(&mut g, live(&rights), request, 10).unwrap().bytes,
            16
        );
    }

    #[test]
    fn whole_batch_or_no_quota_charge_across_sessions() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut event = live(&rights);
        event.access.as_mut().unwrap().quota_bytes = 23;
        assert_eq!(attempt(&mut g, event, MULTI, 0), Err(Denial::OverQuota));
        let access = event.access.as_mut().unwrap();
        access.used_bytes = u64::MAX - 10;
        access.quota_bytes = u64::MAX;
        assert_eq!(attempt(&mut g, event, MULTI, 0), Err(Denial::Overflow));
        assert!(budget.ledger.lock().unwrap().entries.is_empty());
        let held = g.check(live(&rights), MULTI, 0, || Ok(())).unwrap();
        assert_eq!(
            held.totals(),
            Totals {
                messages: 2,
                bytes: 16
            }
        );
        let other = Request {
            command_digest: [2; 32],
            ..SINGLE
        };
        let mut second = guard(&budget);
        assert_eq!(
            attempt(&mut second, live(&rights), other, REPLAY_SECONDS),
            Err(Denial::OverQuota)
        );
        assert_eq!(
            attempt(&mut g, live(&rights), MULTI, REPLAY_SECONDS),
            Err(Denial::Replay)
        );
        drop(held);
        assert!(attempt(&mut second, live(&rights), other, REPLAY_SECONDS).is_ok());
        assert!(attempt(&mut g, live(&rights), MULTI, REPLAY_SECONDS).is_ok());
    }

    #[test]
    fn replay_is_per_command_bounded_and_reclaimable() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        let mut req = Request {
            command_digest: [0; 32],
            ..SINGLE
        };
        assert_eq!(
            attempt(&mut g, live(&rights), req, 0),
            Err(Denial::InvalidDigest)
        );
        for id in 1..=MAX_HISTORY {
            req.command_digest[..size_of::<usize>()].copy_from_slice(&id.to_be_bytes());
            assert!(attempt(&mut g, live(&rights), req, 0).is_ok());
        }
        assert_eq!(attempt(&mut g, live(&rights), req, 1), Err(Denial::Replay));
        assert_eq!(
            attempt(&mut g, live(&rights), SINGLE, 1),
            Err(Denial::Capacity)
        );
        assert!(attempt(&mut g, live(&rights), req, REPLAY_SECONDS).is_ok());
        assert_eq!(budget.ledger.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn invalid_second_literal_never_reserves_a_prefix_or_consumes_the_key() {
        let budget = MailboxBudget::new(1, 2).unwrap();
        let rights = owner();
        let mut g = guard(&budget);
        for marker in [
            "{0}",
            "{7}",
            "{9}",
            "{8+}",
            "{+8}",
            "{8}\r\n",
            "{4294967296}",
            "{}",
        ] {
            let literals = [ITEM, Literal { marker, ..ITEM }];
            assert_eq!(
                attempt(
                    &mut g,
                    live(&rights),
                    Request {
                        literals: &literals,
                        ..MULTI
                    },
                    0
                ),
                Err(Denial::InvalidLiteral)
            );
        }
        for message in [
            b"X: a\r\n\r\nbody\n".as_slice(),
            b"X: a\r\n\r\nbody\r",
            b"\r\r\n",
            b"\n\r",
            b"\0",
            b"\xff",
            b"X:\ra\r\n\r\n",
        ] {
            let marker = format!("{{{}}}", message.len());
            let literals = [
                ITEM,
                Literal {
                    marker: &marker,
                    message,
                    ..ITEM
                },
            ];
            assert_eq!(
                attempt(
                    &mut g,
                    live(&rights),
                    Request {
                        literals: &literals,
                        ..MULTI
                    },
                    0
                ),
                Err(Denial::InvalidLiteral)
            );
        }
        assert_eq!(
            attempt(
                &mut g,
                live(&rights),
                Request {
                    literals: &[],
                    ..SINGLE
                },
                0
            ),
            Err(Denial::CountLimit)
        );
        assert!(budget.ledger.lock().unwrap().entries.is_empty());
        assert!(attempt(&mut g, live(&rights), MULTI, 0).is_ok());
        assert!(validate_message(b"X: y\r\n\r\nbody\r\nend").is_ok());
    }

    #[test]
    fn exact_caps_accept_utf8_octets_and_an_unflagged_message() {
        let rights = owner();
        let access = live(&rights).access.unwrap();
        let policy = Policy {
            max_items: 2,
            max_literal_bytes: 8,
            max_bytes: 13,
            ..Policy::MAX
        };
        let literals = [
            ITEM,
            Literal {
                marker: "{5}",
                flags: &[],
                message: "文\r\n".as_bytes(),
            },
        ];
        let request = Request {
            literals: &literals,
            ..MULTI
        };
        assert_eq!(
            measure(request, access, policy),
            Ok(Totals {
                messages: 2,
                bytes: 13
            })
        );
        let wrong = Request {
            mailbox: "Other",
            ..request
        };
        assert_eq!(measure(wrong, access, policy), Err(Denial::InvalidMailbox));
    }

    #[test]
    fn decoded_names_and_flags_reject_controls_and_invisibles() {
        let rights = owner();
        let access = live(&rights).access.unwrap();
        for c in [
            '\0',
            '\u{c}',
            '\r',
            '\n',
            '\u{7f}',
            '\u{81}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{2002}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("private{c}name");
            assert_eq!(
                measure(
                    Request {
                        mailbox: &name,
                        ..SINGLE
                    },
                    Access {
                        mailbox: &name,
                        ..access
                    },
                    Policy::MAX
                ),
                Err(Denial::InvalidMailbox)
            );
            let literals = [Literal {
                flags: &[&name],
                ..ITEM
            }];
            assert_eq!(
                measure(
                    Request {
                        literals: &literals,
                        ..SINGLE
                    },
                    access,
                    Policy::MAX
                ),
                Err(Denial::InvalidFlag)
            );
        }
        for flags in [
            &[r"\Recent"][..],
            &["$seen"],
            &["blue", "BLUE"],
            &["bad name"],
        ] {
            let literals = [Literal { flags, ..ITEM }];
            assert_eq!(
                measure(
                    Request {
                        literals: &literals,
                        ..SINGLE
                    },
                    access,
                    Policy::MAX
                ),
                Err(Denial::InvalidFlag)
            );
        }
        let limited = evaluate(DelegateRole::Owner.grant(), "-s");
        assert_eq!(
            measure(SINGLE, live(&limited).access.unwrap(), Policy::MAX),
            Err(Denial::AccessDenied)
        );
    }

    #[test]
    fn tenant_role_cannot_combine_scope_class_or_global_grants() {
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["users.read".to_owned(), "roles.manage".to_owned()]);
        assert_eq!(
            check_role(1, Some(1), 1, &security, &permissions, |_| false),
            Ok(())
        );
        for (scope, count) in [(None, 1), (Some(2), 1), (Some(1), 2), (Some(1), 0)] {
            assert_eq!(
                check_role(1, scope, count, &security, &permissions, |_| false),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(
            check_role(1, Some(1), 1, &security, &permissions, |p| p
                == "users.read"),
            Err(Denial::AccessDenied)
        );
        for p in [
            "users.impersonate",
            "domains.write",
            "users.read.extra",
            "Users.read",
        ] {
            let mut perms = permissions.clone();
            perms.insert(p.to_owned());
            assert_eq!(
                check_role(1, Some(1), 1, &security, &perms, |_| false),
                Err(Denial::AccessDenied)
            );
        }
    }

    #[test]
    fn classes_match_the_canonical_permission_table() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut checked = 0;
        for line in table.lines().filter(|l| l.trim_start().starts_with("(\"")) {
            let (key, classes) = line.split_once(", &[").unwrap();
            let key = key.split('"').nth(1).unwrap();
            let classes: Vec<_> = classes.split('"').skip(1).step_by(2).collect();
            assert_eq!(permission_classes(key), classes);
            checked += 1;
        }
        assert_eq!(checked, 40);
    }
}
