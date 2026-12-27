//! SEARCH and ESEARCH preflight, including UID forms. Share one UserBudget
//! per tenant/user across sessions and generations, and one Guard per binding.
//! Supply fresh trusted evidence, monotonic milliseconds and the unmodified
//! decoded tree. Framing, charset, date validation and RETURN remain separate.
//!
//! Hold the admission until work stops. Arm cancellation at its exclusive
//! deadline, checkpoint between batches and before delivery, and stop on any
//! error. Only execute the admitted tree against the same committed selection.
#![forbid(unsafe_code)]

pub use crate::esearch_return_cap_guard::Binding;
use crate::imap_search_cost_cap_guard::{MAX_DEPTH, MAX_TIMEOUT_MS};
use crate::search_ast_planner::{
    NumberSpace, SearchKey, Selection, Stats, TextField, MAX_COST, MAX_LITERAL_BYTES, MAX_RANGES,
    MAX_SET_BYTES, MAX_TERMS, MAX_TOTAL_BYTES,
};
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::sync::Mutex;

const MAX_HISTORY: usize = 1024;
/// Retain cost and replay evidence for at least the longest possible run.
pub const WINDOW_MS: i64 = MAX_TIMEOUT_MS;
type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: usize,
    pub max_clauses: usize,
    pub max_scans: usize,
    pub max_wildcards: usize,
    pub max_span: usize,
    pub max_cost: usize,
    pub max_concurrent: usize,
    pub max_window_cost: usize,
    pub timeout_ms: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_depth: MAX_DEPTH,
        max_clauses: MAX_TERMS,
        max_scans: 16,
        max_wildcards: 64,
        max_span: 1_000_000,
        max_cost: MAX_COST,
        max_concurrent: 32,
        max_window_cost: 65_536,
        timeout_ms: MAX_TIMEOUT_MS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_clauses).contains(&self.max_clauses)
            || !(1..=ceiling.max_scans).contains(&self.max_scans)
            || !(1..=ceiling.max_wildcards).contains(&self.max_wildcards)
            || !(1..=ceiling.max_span).contains(&self.max_span)
            || !(1..=ceiling.max_cost).contains(&self.max_cost)
            || !(1..=ceiling.max_concurrent).contains(&self.max_concurrent)
            || !(1..=ceiling.max_window_cost).contains(&self.max_window_cost)
            || !(1..=ceiling.timeout_ms).contains(&self.timeout_ms)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// Ordered from weakest to strongest so later evidence can only escalate.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Terminal(Terminal),
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidSelection,
    InvalidKey,
    InvalidLiteral,
    InvalidSet,
    InvalidDigest,
    DepthLimit,
    ClauseLimit,
    ScanLimit,
    WildcardLimit,
    SpanLimit,
    RangeLimit,
    ByteLimit,
    CostLimit,
    ConcurrencyLimit,
    WindowLimit,
    Replay,
    TimedOut,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub eligible: bool,
    pub grant: Grant<'a>,
    pub selection: Selection,
    pub policy: Policy,
}

pub struct Authority<'a> {
    pub user: &'a UserPrincipal,
    pub mailbox: &'a MailboxPrincipal,
    /// Supply when the session carries administrative authority. It never
    /// substitutes for the sealed user, mailbox or effective read rights.
    pub admin: Option<&'a AdminPrincipal>,
}

#[derive(Clone, Copy)]
pub enum Query<'a> {
    Search(SearchKey<'a>),
    Esearch(SearchKey<'a>),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of a unique server-issued command ID, stable across retries.
    /// Never use the client's tag or a hash of the search terms.
    pub command_digest: [u8; 32],
    pub query: Query<'a>,
}

struct DirectFacts {
    domain_id: Option<i64>,
    user_id: i64,
    user_generation: Generation,
    guest: bool,
    user_impersonated: bool,
    user_agent: bool,
    mailbox_actor: i64,
    mailbox_id: i64,
    mailbox_generation: Generation,
    mailbox_impersonated: bool,
    mailbox_agent: bool,
    can_read: bool,
}

struct AdminFacts<'a> {
    actor: i64,
    generation: Generation,
    scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod_enforced: bool,
    classes: &'a BTreeSet<String>,
    permissions: &'a BTreeSet<String>,
}

impl DirectFacts {
    fn verify(&self, binding: Binding) -> Result<(), Error> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.user_generation != binding.generation
            || self.guest
            || self.user_impersonated
            || self.user_agent
            || self.mailbox_actor != self.user_id
            || self.mailbox_id != binding.mailbox_id
            || self.mailbox_generation != binding.generation
            || self.mailbox_impersonated
            || self.mailbox_agent
            || !self.can_read
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

impl AdminFacts<'_> {
    fn verify(
        &self,
        binding: Binding,
        user_id: i64,
        global_any: impl Fn(&str) -> bool,
        refused_for_scope: impl Fn(&str) -> bool,
    ) -> Result<(), Error> {
        let tenant = binding.tenant_id;
        if self.actor != user_id
            || self.generation != binding.generation
            || self.scope != Some(tenant)
            || !self.unconfined
            || self.roles != 1
            || !self.sod_enforced
            || self.classes.len() != 1
            || self.permissions.is_empty()
            || self.permissions.len() > MAX_SCOPES
            || self.permissions.iter().any(|p| {
                p.len() > MAX_SCOPE_BYTES
                    || p == "users.impersonate"
                    || global_any(p.as_str())
                    || refused_for_scope(p.as_str())
                    || !permission_classes(p)
                        .iter()
                        .any(|class| self.classes.contains(*class))
            })
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Error> {
        let Self { user, mailbox, .. } = self;
        DirectFacts {
            domain_id: user.domain_id(),
            user_id: user.user().get(),
            user_generation: user.generation(),
            guest: user.is_guest(),
            user_impersonated: user.impersonator().is_some(),
            user_agent: user.agent_grant_id().is_some(),
            mailbox_actor: mailbox.actor().get(),
            mailbox_id: mailbox.mailbox().get(),
            mailbox_generation: mailbox.generation(),
            mailbox_impersonated: mailbox.impersonator().is_some(),
            mailbox_agent: mailbox.agent_grant_id().is_some(),
            can_read: mailbox.authority().can_read(),
        }
        .verify(binding)
    }

    fn authorize(&self, binding: Binding) -> Result<(), Error> {
        self.require_direct_user(binding)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        AdminFacts {
            actor: admin.actor().get(),
            generation: admin.generation(),
            scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod_enforced: admin.sod_enforced(),
            classes: admin.active_sod_classes(),
            permissions: admin.permissions(),
        }
        .verify(
            binding,
            self.user.user().get(),
            |p| admin.global_any(&[p]),
            |p| admin.refused_for_scope(&[p]),
        )
    }
}

// Both canonical catalogs are crate-private. Check parity against
// admin-identity's PERM_CLASSES below. Unknown permissions have no class.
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

pub struct UserBudget {
    tenant_id: i64,
    user_id: i64,
    ceiling: Policy,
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
    start: i64,
    deadline: i64,
    expires: i64,
    units: usize,
}

impl Ledger {
    // Apply the same live limits on admission and on revalidation. A finished
    // or timed-out command still consumes its original rolling-window cost.
    fn check_usage(&self, policy: Policy, now: i64, proposed: Option<&Entry>) -> Result<(), Error> {
        let mut active = 0;
        let mut units = 0;
        for entry in self
            .entries
            .iter()
            .chain(proposed)
            .filter(|e| e.expires > now)
        {
            active = add(
                active,
                usize::from(entry.deadline > now),
                policy.max_concurrent,
                Error::ConcurrencyLimit,
            )?;
            units = add(
                units,
                entry.units,
                policy.max_window_cost,
                Error::WindowLimit,
            )?;
        }
        Ok(())
    }

    fn reserve(&mut self, policy: Policy, entry: Entry) -> Result<(), Error> {
        let now = entry.start;
        if now < self.last_now {
            return Err(Error::InvalidTime);
        }
        if self
            .entries
            .iter()
            .any(|e| e.expires > now && e.binding == entry.binding && e.digest == entry.digest)
        {
            return Err(Error::Replay);
        }
        self.check_usage(policy, now, Some(&entry))?;
        self.entries.retain(|e| e.expires > now);
        if self.entries.len() >= MAX_HISTORY {
            return Err(Error::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.entries.push(entry);
        self.last_now = now;
        Ok(())
    }
}

pub struct Guard<'a> {
    binding: Binding,
    budget: &'a UserBudget,
    terminal: Option<Terminal>,
}

#[must_use]
pub struct Admission<'a> {
    budget: &'a UserBudget,
    binding: Binding,
    digest: Digest,
    start: i64,
    selection: Selection,
    cost: Cost,
    deadline: i64,
}

impl Admission<'_> {
    pub fn cost(&self) -> Cost {
        self.cost
    }

    pub fn deadline_ms(&self) -> i64 {
        self.deadline
    }

    fn matches(&self, entry: &Entry) -> bool {
        entry.binding == self.binding && entry.start == self.start && entry.digest == self.digest
    }
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        // Release concurrency only. A late drop cannot release a replacement
        // admitted after the original entry expired, even for the same key.
        if let Ok(mut ledger) = self.budget.ledger.lock() {
            if let Some(entry) = ledger.entries.iter_mut().find(|e| self.matches(e)) {
                entry.deadline = self.start;
            }
        }
    }
}

impl UserBudget {
    pub fn new(tenant_id: i64, user_id: i64, ceiling: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 || user_id <= 0 {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            tenant_id,
            user_id,
            ceiling,
            ledger: Mutex::default(),
        })
    }

    pub fn bind(&self, binding: Binding, authority: &Authority<'_>) -> Result<Guard<'_>, Error> {
        authority.authorize(binding)?;
        self.bind_verified(binding)
    }

    fn bind_verified(&self, binding: Binding) -> Result<Guard<'_>, Error> {
        if binding.tenant_id != self.tenant_id
            || binding.user_id != self.user_id
            || binding.mailbox_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        Ok(Guard {
            binding,
            budget: self,
            terminal: None,
        })
    }
}

impl<'a> Guard<'a> {
    /// Clockless trusted lifecycle input. Success conveys no authority.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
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
            .map_or(Ok(()), |why| Err(Error::Terminal(why)))
    }

    fn check(
        &mut self,
        binding: Binding,
        live: Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<i64, Error> {
        if binding != self.binding {
            return Err(Error::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Error::AccessDenied);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if live.quarantined {
            return Err(Error::Quarantined);
        }
        live.policy.validate(self.budget.ceiling)?;
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        let expires = deadline(now, WINDOW_MS)?;
        let selection = live.selection;
        if selection.scope.user_id != binding.user_id
            || selection.scope.mailbox_id != binding.mailbox_id
            || selection.scope.folder_id <= 0
            || (selection.max_sequence == 0 && selection.max_uid != 0)
        {
            return Err(Error::InvalidSelection);
        }
        Ok(expires)
    }

    pub fn admit(
        &mut self,
        authority: &Authority<'_>,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission<'a>, Error> {
        self.start(live, request, now, || authority.authorize(live.binding))
    }

    fn start(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Admission<'a>, Error> {
        let expires = self.check(request.binding, live, now, authorize)?;
        let digest = Digest::new(request.command_digest.into());
        if digest == Digest::new([0; 32].into()) {
            return Err(Error::InvalidDigest);
        }
        let end = deadline(now, live.policy.timeout_ms)?;
        let cost = live.policy.measure(request.query, live.selection)?;
        let entry = Entry {
            binding: request.binding,
            digest: digest.clone(),
            start: now,
            deadline: end,
            expires,
            units: cost.stats.cost,
        };
        self.budget
            .ledger
            .lock()
            .map_err(|_| Error::Capacity)?
            .reserve(live.policy, entry)?;
        Ok(Admission {
            budget: self.budget,
            binding: request.binding,
            digest,
            start: now,
            selection: live.selection,
            cost,
            deadline: end,
        })
    }

    pub fn checkpoint(
        &mut self,
        authority: &Authority<'_>,
        live: Snapshot<'_>,
        admission: &mut Admission<'_>,
        now: i64,
    ) -> Result<(), Error> {
        self.resume(live, admission, now, || authority.authorize(live.binding))
    }

    fn resume(
        &mut self,
        live: Snapshot<'_>,
        admission: &mut Admission<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !std::ptr::eq(self.budget, admission.budget) {
            return Err(Error::AccessDenied);
        }
        self.check(admission.binding, live, now, authorize)?;
        if live.selection.scope != admission.selection.scope
            || live.selection.max_uid != admission.selection.max_uid
            || live.selection.max_sequence != admission.selection.max_sequence
        {
            return Err(Error::InvalidSelection);
        }
        let mut ledger = self.budget.ledger.lock().map_err(|_| Error::Capacity)?;
        if now < ledger.last_now {
            return Err(Error::InvalidTime);
        }
        let end = admission
            .deadline
            .min(deadline(admission.start, live.policy.timeout_ms)?);
        let entry = ledger
            .entries
            .iter_mut()
            .find(|e| admission.matches(e))
            .ok_or(Error::TimedOut)?;
        entry.deadline = end;
        admission.deadline = end;
        ledger.last_now = now;
        if now >= end {
            return Err(Error::TimedOut);
        }
        admission.cost.validate(live.policy)?;
        ledger.check_usage(live.policy, now, None)
    }
}

fn deadline(start: i64, duration: i64) -> Result<i64, Error> {
    start
        .checked_add(duration)
        .filter(|&end| end < i64::MAX)
        .ok_or(Error::InvalidTime)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cost {
    pub stats: Stats,
    pub scans: usize,
    pub wildcards: usize,
    pub span: usize,
}

fn add(value: usize, amount: usize, limit: usize, error: Error) -> Result<usize, Error> {
    value
        .checked_add(amount)
        .filter(|&n| n <= limit)
        .ok_or(error)
}

impl Policy {
    fn measure(self, query: Query<'_>, selection: Selection) -> Result<Cost, Error> {
        let (Query::Search(root) | Query::Esearch(root)) = query;
        let mut cost = Cost::default();
        let mut pending = Vec::new();
        pending
            .try_reserve(self.max_clauses)
            .map_err(|_| Error::Capacity)?;
        pending.push((root, 1usize));
        cost.stats.terms = 1;
        while let Some((key, depth)) = pending.pop() {
            cost.stats.depth = cost.stats.depth.max(depth);
            cost.charge(1)?;
            // Charge all pending siblings before walking a slice. A shared
            // subtree costs the same as repeating it on the wire.
            let mut children = |count| {
                if count == 0 {
                    return Err(Error::InvalidKey);
                }
                cost.stats.terms = add(
                    cost.stats.terms,
                    count,
                    self.max_clauses,
                    Error::ClauseLimit,
                )?;
                add(depth, 1, self.max_depth, Error::DepthLimit)
            };
            match key {
                SearchKey::And(keys) => {
                    let next = children(keys.len())?;
                    pending.extend(keys.iter().copied().map(|key| (key, next)));
                }
                SearchKey::Or(left, right) => {
                    let next = children(2)?;
                    cost.charge(4)?;
                    pending.push((*left, next));
                    pending.push((*right, next));
                }
                SearchKey::Not(key) => {
                    let next = children(1)?;
                    cost.charge(2)?;
                    pending.push((*key, next));
                }
                SearchKey::Set(space, raw) => {
                    cost.set(self, selection, space, raw)?;
                }
                SearchKey::Keyword(name) => {
                    cost.name(name, b"(){%*\"\\]")?;
                    cost.charge(8)?;
                }
                SearchKey::Text(field, bytes) => {
                    if let TextField::Header(name) = field {
                        cost.name(name, b":")?;
                    }
                    if matches!(field, TextField::Body | TextField::Text) {
                        cost.scans = add(cost.scans, 1, self.max_scans, Error::ScanLimit)?;
                    }
                    cost.charge(match field {
                        TextField::Body => 128,
                        TextField::Text => 256,
                        _ => 16,
                    })?;
                    cost.literal(self, bytes)?;
                }
                SearchKey::All
                | SearchKey::Date(..)
                | SearchKey::Flag(_)
                | SearchKey::Larger(_)
                | SearchKey::Smaller(_) => {}
            }
            cost.validate(self)?;
        }
        Ok(cost)
    }
}

impl Cost {
    fn validate(self, policy: Policy) -> Result<(), Error> {
        for (used, limit, error) in [
            (self.stats.depth, policy.max_depth, Error::DepthLimit),
            (self.stats.terms, policy.max_clauses, Error::ClauseLimit),
            (self.scans, policy.max_scans, Error::ScanLimit),
            (self.wildcards, policy.max_wildcards, Error::WildcardLimit),
            (self.span, policy.max_span, Error::SpanLimit),
            (self.stats.cost, policy.max_cost, Error::CostLimit),
        ] {
            if used > limit {
                return Err(error);
            }
        }
        Ok(())
    }

    fn charge(&mut self, amount: usize) -> Result<(), Error> {
        self.stats.cost = add(self.stats.cost, amount, MAX_COST, Error::CostLimit)?;
        Ok(())
    }

    fn bytes(&mut self, len: usize) -> Result<(), Error> {
        self.stats.bytes = add(self.stats.bytes, len, MAX_TOTAL_BYTES, Error::ByteLimit)?;
        self.charge(len.div_ceil(64))
    }

    fn name(&mut self, name: &str, excluded: &[u8]) -> Result<(), Error> {
        if !(1..=255).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !excluded.contains(&b))
        {
            return Err(Error::InvalidKey);
        }
        self.bytes(name.len())
    }

    fn wildcard(&mut self, policy: Policy) -> Result<(), Error> {
        self.wildcards = add(
            self.wildcards,
            1,
            policy.max_wildcards,
            Error::WildcardLimit,
        )?;
        self.charge(4)
    }

    fn literal(&mut self, policy: Policy, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_LITERAL_BYTES {
            return Err(Error::ByteLimit);
        }
        self.bytes(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidLiteral)?;
        for c in text.chars() {
            if forbidden(c) {
                return Err(Error::InvalidLiteral);
            }
            // Conservative metacharacter accounting only. SEARCH still
            // matches literals, including SQL LIKE metacharacters.
            if matches!(c, '*' | '%' | '?' | '_') {
                self.wildcard(policy)?;
            }
        }
        Ok(())
    }

    fn set(
        &mut self,
        policy: Policy,
        selection: Selection,
        space: NumberSpace,
        raw: &str,
    ) -> Result<(), Error> {
        if raw.len() > MAX_SET_BYTES {
            return Err(Error::ByteLimit);
        }
        self.bytes(raw.len())?;
        let last = match space {
            NumberSpace::Uid => selection.max_uid,
            NumberSpace::Sequence => selection.max_sequence,
        };
        for member in raw.split(',') {
            self.stats.ranges = add(self.stats.ranges, 1, MAX_RANGES, Error::RangeLimit)?;
            let mut endpoint = |s: &str| {
                if s == "*" {
                    self.wildcard(policy)?;
                    return (last != 0).then_some(last).ok_or(Error::InvalidSet);
                }
                if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::InvalidSet);
                }
                let n = s.parse::<u32>().map_err(|_| Error::InvalidSet)?;
                if space == NumberSpace::Sequence && n > last {
                    return Err(Error::InvalidSet);
                }
                Ok(n)
            };
            // Resolve each star once. Charge inclusive widths before any
            // clipping, reversal, overlap removal or short circuiting.
            let width = if let Some((left, right)) = member.split_once(':') {
                endpoint(left)?
                    .abs_diff(endpoint(right)?)
                    .checked_add(1)
                    .ok_or(Error::SpanLimit)?
            } else {
                endpoint(member)?;
                1
            };
            let width = usize::try_from(width).map_err(|_| Error::SpanLimit)?;
            self.span = add(self.span, width, policy.max_span, Error::SpanLimit)?;
            self.charge(2)?;
            self.charge(width.div_ceil(512))?;
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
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
    use crate::search_ast_planner::{NumberSpace::*, Scope, SearchKey::*};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TARGET: Binding = Binding {
        tenant_id: 71231,
        user_id: 83572,
        mailbox_id: 94243,
        generation: Generation(4),
    };

    fn budget() -> UserBudget {
        UserBudget::new(TARGET.tenant_id, TARGET.user_id, Policy::MAX).unwrap()
    }

    fn live(binding: Binding) -> Snapshot<'static> {
        Snapshot {
            binding,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            eligible: true,
            grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
            selection: Selection {
                scope: Scope {
                    user_id: binding.user_id,
                    mailbox_id: binding.mailbox_id,
                    folder_id: 5,
                },
                max_sequence: 10,
                max_uid: 100,
            },
            policy: Policy::MAX,
        }
    }

    fn request(binding: Binding, id: u8) -> Request<'static> {
        Request {
            binding,
            command_digest: [id; 32],
            query: Query::Search(All),
        }
    }

    fn start<'a>(
        guard: &mut Guard<'a>,
        live: Snapshot<'_>,
        id: u8,
        now: i64,
    ) -> Result<Admission<'a>, Error> {
        guard.start(live, request(live.binding, id), now, || Ok(()))
    }

    #[test]
    fn binding_precedes_observation_and_latches() {
        let budget = budget();
        for binding in [
            Binding {
                tenant_id: 1,
                ..TARGET
            },
            Binding {
                user_id: 2,
                ..TARGET
            },
            Binding {
                mailbox_id: 3,
                ..TARGET
            },
            Binding {
                generation: Generation(5),
                ..TARGET
            },
        ] {
            let mut guard = budget.bind_verified(TARGET).unwrap();
            let mut s = live(TARGET);
            s.quarantined = true;
            s.legal_hold = true;
            assert_eq!(
                guard.start(s, request(binding, 1), -1, || Ok(())).err(),
                Some(Error::AccessDenied)
            );
            assert_eq!(
                guard.observe(Snapshot { binding, ..s }),
                Err(Error::AccessDenied)
            );
            assert_eq!(guard.observe(live(TARGET)), Ok(()));
            s.legal_hold = false;
            assert_eq!(
                guard.start(s, request(binding, 1), -1, || Ok(())).err(),
                Some(Error::AccessDenied)
            );
            s.revoked = true;
            assert_eq!(guard.observe(s), Err(Error::Terminal(Terminal::Revoked)));
            assert_eq!(
                guard.start(s, request(binding, 1), 0, || Ok(())).err(),
                Some(Error::AccessDenied)
            );
            assert_eq!(guard.observe(live(binding)), Err(Error::AccessDenied));
        }
        for binding in [
            Binding {
                generation: Generation(0),
                ..TARGET
            },
            Binding {
                tenant_id: 0,
                ..TARGET
            },
            Binding {
                mailbox_id: -1,
                ..TARGET
            },
            Binding {
                user_id: 0,
                ..TARGET
            },
        ] {
            assert_eq!(
                budget.bind_verified(binding).err(),
                Some(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn clockless_evidence_escalates_and_survives_stale_snapshots() {
        let budget = budget();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let mut s = live(TARGET);
        s.policy.timeout_ms = 0;
        s.disabled = true;
        s.quarantined = true;
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            match reason {
                Terminal::Disabled => s.disabled = true,
                Terminal::Revoked => s.grant = Grant::Revoked,
                Terminal::Compromised => s.compromised = true,
                Terminal::Locked => s.locked = true,
                Terminal::Immutable => s.immutable = true,
                Terminal::LegalHold => s.legal_hold = true,
            }
            let denied = guard.start(s, request(TARGET, 0), -1, || Err(Error::AccessDenied));
            assert_eq!(denied.err(), Some(Error::Terminal(reason)));
            assert_eq!(guard.observe(live(TARGET)), Err(Error::Terminal(reason)));
        }
        assert_eq!(
            guard.observe(Snapshot {
                revoked: true,
                ..live(TARGET)
            }),
            Err(Error::Terminal(Terminal::LegalHold))
        );
    }

    #[test]
    fn authorization_and_quarantine_precede_all_cost_and_clock_checks() {
        let budget = budget();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let mut s = live(TARGET);
        s.quarantined = true;
        s.policy.max_cost = 0;
        s.selection.scope.folder_id = 0;
        for quarantined in [false, true] {
            let live = Snapshot { quarantined, ..s };
            assert_eq!(
                guard
                    .start(live, request(TARGET, 0), i64::MAX, || Err(
                        Error::AccessDenied
                    ))
                    .err(),
                Some(Error::AccessDenied)
            );
            for grant in [
                Grant::Active(&[Permission::Read]),
                Grant::Active(&[Permission::Lookup]),
                Grant::Active(&[Permission::Lookup; 12]),
            ] {
                assert_eq!(
                    start(&mut guard, Snapshot { grant, ..live }, 0, -1).err(),
                    Some(Error::AccessDenied)
                );
            }
        }
        assert_eq!(start(&mut guard, s, 0, -1).err(), Some(Error::Quarantined));
        drop(start(&mut guard, live(TARGET), 1, 0).unwrap());
    }

    #[test]
    fn bad_policy_or_time_cannot_age_or_clear_entries() {
        let budget = budget();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let mut s = live(TARGET);
        let mut first = start(&mut guard, s, 1, 2).unwrap();
        for now in [-1, 1, i64::MAX, i64::MAX - WINDOW_MS] {
            assert_eq!(start(&mut guard, s, 2, now).err(), Some(Error::InvalidTime));
        }
        assert_eq!(
            guard.resume(s, &mut first, i64::MAX, || Ok(())),
            Err(Error::InvalidTime)
        );
        s.policy.max_clauses = MAX_TERMS + 1;
        assert_eq!(
            start(&mut guard, s, 2, WINDOW_MS * 2).err(),
            Some(Error::InvalidPolicy)
        );
        assert_eq!(
            guard.resume(s, &mut first, WINDOW_MS * 2, || Ok(())),
            Err(Error::InvalidPolicy)
        );
        s = live(TARGET);
        assert_eq!(
            start(&mut guard, s, 0, WINDOW_MS * 2).err(),
            Some(Error::InvalidDigest)
        );
        assert_eq!(start(&mut guard, s, 1, 2).err(), Some(Error::Replay));
        guard.resume(s, &mut first, 2, || Ok(())).unwrap();
        assert_eq!(first.deadline_ms(), WINDOW_MS + 2);
    }

    #[test]
    fn shared_budget_releases_slots_but_retains_charges_and_scoped_replays() {
        let budget = budget();
        let other = Binding {
            mailbox_id: 111,
            ..TARGET
        };
        let mut a = budget.bind_verified(TARGET).unwrap();
        let mut b = budget.bind_verified(other).unwrap();
        let mut s = live(TARGET);
        s.policy.max_concurrent = 1;
        s.policy.max_window_cost = 2;
        let t = Snapshot {
            policy: s.policy,
            ..live(other)
        };
        let first = start(&mut a, s, 1, 0).unwrap();
        assert_eq!(start(&mut b, t, 1, 1).err(), Some(Error::ConcurrencyLimit));
        drop(first);
        let second = start(&mut b, t, 1, 1).unwrap();
        drop(second);
        assert_eq!(start(&mut a, s, 1, 2).err(), Some(Error::Replay));
        assert_eq!(start(&mut a, s, 2, 2).err(), Some(Error::WindowLimit));
        drop(start(&mut a, s, 1, WINDOW_MS).unwrap());
        assert_eq!(start(&mut b, t, 1, WINDOW_MS).err(), Some(Error::Replay));
        drop(start(&mut b, t, 1, WINDOW_MS + 1).unwrap());
    }

    #[test]
    fn checkpoints_enforce_shared_limits_and_cannot_cross_bindings() {
        let budget = budget();
        let other = Binding {
            generation: Generation(7),
            ..TARGET
        };
        let mut a = budget.bind_verified(TARGET).unwrap();
        let mut b = budget.bind_verified(other).unwrap();
        let mut first = start(&mut a, live(TARGET), 1, 0).unwrap();
        let second = start(&mut b, live(other), 1, 0).unwrap();
        let mut s = live(TARGET);
        s.legal_hold = true;
        assert_eq!(
            b.resume(s, &mut first, 1, || Ok(())),
            Err(Error::AccessDenied)
        );
        assert_eq!(b.observe(live(other)), Ok(()));
        s.legal_hold = false;
        s.policy.max_concurrent = 1;
        assert_eq!(
            a.resume(s, &mut first, 1, || Ok(())),
            Err(Error::ConcurrencyLimit)
        );
        drop(second);
        s.policy.max_window_cost = 1;
        assert_eq!(
            a.resume(s, &mut first, 1, || Ok(())),
            Err(Error::WindowLimit)
        );
        s.policy.max_window_cost = 2;
        a.resume(s, &mut first, 1, || Ok(())).unwrap();
        s.revoked = true;
        assert_eq!(
            a.resume(s, &mut first, -1, || Err(Error::AccessDenied)),
            Err(Error::Terminal(Terminal::Revoked))
        );
        assert_eq!(b.observe(live(other)), Ok(()));
    }

    #[test]
    fn checkpoint_rechecks_scope_cost_and_original_deadline() {
        let budget = budget();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let mut s = live(TARGET);
        let query = Query::Esearch(Text(TextField::Body, b"needle"));
        let mut run = guard
            .start(
                s,
                Request {
                    query,
                    ..request(TARGET, 1)
                },
                10,
                || Ok(()),
            )
            .unwrap();
        s.selection.max_uid = 101;
        assert_eq!(
            guard.resume(s, &mut run, 11, || Ok(())),
            Err(Error::InvalidSelection)
        );
        s = live(TARGET);
        s.policy.max_cost = 1;
        assert_eq!(
            guard.resume(s, &mut run, 11, || Ok(())),
            Err(Error::CostLimit)
        );
        s = live(TARGET);
        s.policy.timeout_ms = 5;
        guard.resume(s, &mut run, 12, || Ok(())).unwrap();
        guard.resume(live(TARGET), &mut run, 14, || Ok(())).unwrap();
        assert_eq!(run.deadline_ms(), 15);
        assert_eq!(
            guard.resume(live(TARGET), &mut run, 15, || Ok(())),
            Err(Error::TimedOut)
        );
        assert_eq!(
            guard.resume(live(TARGET), &mut run, 14, || Ok(())),
            Err(Error::InvalidTime)
        );
        s.policy.max_concurrent = 1;
        drop(start(&mut guard, s, 2, 15).unwrap());
        let replacement = start(&mut guard, s, 1, 10 + WINDOW_MS).unwrap();
        drop(run);
        assert_eq!(
            start(&mut guard, s, 3, 10 + WINDOW_MS).err(),
            Some(Error::ConcurrencyLimit)
        );
        drop(replacement);
    }

    #[test]
    fn history_is_bounded_and_reclaimed_at_the_exclusive_boundary() {
        let budget = budget();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let s = live(TARGET);
        for n in 1..=MAX_HISTORY {
            let mut req = request(TARGET, 1);
            req.command_digest[..8].copy_from_slice(&(n as u64).to_be_bytes());
            drop(guard.start(s, req, 0, || Ok(())).unwrap());
        }
        assert_eq!(
            start(&mut guard, s, 2, WINDOW_MS - 1).err(),
            Some(Error::Capacity)
        );
        drop(start(&mut guard, s, 2, WINDOW_MS).unwrap());
        assert_eq!(budget.ledger.lock().unwrap().entries.len(), 1);
    }

    fn measure(policy: Policy, key: SearchKey<'_>) -> Result<Cost, Error> {
        policy.measure(Query::Search(key), live(TARGET).selection)
    }

    #[test]
    fn live_limits_can_only_narrow_the_user_ceiling() {
        let ceiling = Policy {
            max_depth: 2,
            max_span: 4,
            ..Policy::MAX
        };
        let budget = UserBudget::new(TARGET.tenant_id, TARGET.user_id, ceiling).unwrap();
        let mut guard = budget.bind_verified(TARGET).unwrap();
        let mut s = live(TARGET);
        s.policy = ceiling;
        for policy in [
            Policy {
                max_depth: 3,
                ..ceiling
            },
            Policy {
                max_span: 5,
                ..ceiling
            },
            Policy {
                timeout_ms: 0,
                ..ceiling
            },
            Policy {
                max_concurrent: 0,
                ..ceiling
            },
            Policy {
                max_window_cost: usize::MAX,
                ..ceiling
            },
        ] {
            let invalid = Snapshot { policy, ..s };
            assert_eq!(
                start(&mut guard, invalid, 1, 5).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let req = Request {
            query: Query::Search(Not(&All)),
            ..request(TARGET, 1)
        };
        let run = guard.start(s, req, 0, || Ok(())).unwrap();
        assert_eq!(run.cost().stats.depth, 2);
    }

    #[test]
    fn charge_all_branches_before_short_circuiting() {
        let body = Text(TextField::Body, b"ab*");
        let text = Text(TextField::Text, b"cd%?");
        let branch = Or(&body, &text);
        let tree = And(&[Not(&branch), branch]);
        let cost = measure(Policy::MAX, tree).unwrap();
        assert_eq!(
            (
                cost.stats.depth,
                cost.stats.terms,
                cost.scans,
                cost.wildcards
            ),
            (4, 8, 4, 6)
        );
        assert_eq!(
            Policy::MAX.measure(Query::Esearch(tree), live(TARGET).selection),
            Ok(cost)
        );
        for (policy, error) in [
            (
                Policy {
                    max_depth: 3,
                    ..Policy::MAX
                },
                Error::DepthLimit,
            ),
            (
                Policy {
                    max_clauses: 7,
                    ..Policy::MAX
                },
                Error::ClauseLimit,
            ),
            (
                Policy {
                    max_scans: 3,
                    ..Policy::MAX
                },
                Error::ScanLimit,
            ),
            (
                Policy {
                    max_wildcards: 5,
                    ..Policy::MAX
                },
                Error::WildcardLimit,
            ),
            (
                Policy {
                    max_cost: cost.stats.cost - 1,
                    ..Policy::MAX
                },
                Error::CostLimit,
            ),
        ] {
            assert_eq!(measure(policy, tree), Err(error));
        }
        assert_eq!(measure(Policy::MAX, And(&[])), Err(Error::InvalidKey));
        assert_eq!(
            measure(Policy::MAX, And(&[All; MAX_TERMS])),
            Err(Error::ClauseLimit)
        );
        assert_eq!(
            add(usize::MAX, 1, usize::MAX, Error::CostLimit),
            Err(Error::CostLimit)
        );
    }

    #[test]
    fn range_cost_precedes_clipping_merging_and_reversal() {
        let p = Policy {
            max_span: 8,
            ..Policy::MAX
        };
        let key = And(&[Set(Uid, "*:98,98:100"), Set(Sequence, "9:*")]);
        let cost = measure(p, key).unwrap();
        assert_eq!((cost.span, cost.stats.ranges, cost.wildcards), (8, 3, 2));
        for raw in ["4294967295:1", "1:4294967295", "*:1", "1:5,5:1", "1:5,1:5"] {
            assert_eq!(measure(p, Set(Uid, raw)), Err(Error::SpanLimit));
        }
        for raw in [
            "0",
            "-0.0",
            "01",
            "+1",
            "",
            "1:",
            ":*",
            "1,2,",
            "1::2",
            "4294967296",
            "1:\u{c}2",
        ] {
            assert_eq!(measure(p, Set(Uid, raw)), Err(Error::InvalidSet));
        }
        assert_eq!(measure(p, Set(Sequence, "11")), Err(Error::InvalidSet));
        let mut empty = live(TARGET).selection;
        empty.max_uid = 0;
        assert_eq!(
            p.measure(Query::Search(Set(Uid, "*")), empty),
            Err(Error::InvalidSet)
        );
        assert_eq!(
            measure(
                Policy {
                    max_wildcards: 1,
                    ..p
                },
                key
            ),
            Err(Error::WildcardLimit)
        );
    }

    #[test]
    fn invisible_or_oversized_inputs_are_refused_without_echoing_them() {
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let secret = format!("private{c}needle");
            let result = measure(Policy::MAX, Text(TextField::Body, secret.as_bytes()));
            assert_eq!(format!("{result:?}"), "Err(InvalidLiteral)");
            assert_eq!(
                measure(Policy::MAX, Keyword(&secret)),
                Err(Error::InvalidKey)
            );
            assert_eq!(
                measure(Policy::MAX, Text(TextField::Header(&secret), b"")),
                Err(Error::InvalidKey)
            );
        }
        assert_eq!(
            measure(Policy::MAX, Text(TextField::Text, &[0xff])),
            Err(Error::InvalidLiteral)
        );
        assert_eq!(
            measure(
                Policy::MAX,
                Text(TextField::Body, &[0; MAX_LITERAL_BYTES + 1])
            ),
            Err(Error::ByteLimit)
        );
        let cost = measure(
            Policy::MAX,
            Text(TextField::Subject, "private needle 文".as_bytes()),
        )
        .unwrap();
        assert!(!format!("{cost:?}").contains("private"));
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
        for unknown in ["users.impersonate", "users.read.more", "Users.read", ""] {
            assert!(permission_classes(unknown).is_empty());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 128, failure_persistence: None, rng_seed: RngSeed::Fixed(0x9051_4731),
            ..ProptestConfig::default()
        })]
        #[test]
        fn uid_width_is_symmetric(
            a in 1u32..=1_000_000,
            b in prop_oneof![1u32..=1_000_000, 1u32..=u32::MAX],
        ) {
            let forward = measure(Policy::MAX, Set(Uid, &format!("{a}:{b}")));
            let reverse = measure(Policy::MAX, Set(Uid, &format!("{b}:{a}")));
            prop_assert_eq!(forward, reverse);
            let width = u64::from(a.abs_diff(b)) + 1;
            if width > Policy::MAX.max_span as u64 {
                prop_assert_eq!(forward, Err(Error::SpanLimit));
            } else {
                prop_assert_eq!(forward.map(|c| c.span as u64), Ok(width));
            }
        }
    }

    #[test]
    fn direct_and_admin_facts_block_scope_splicing_and_delegation() {
        let b = Binding {
            tenant_id: 7,
            user_id: 19,
            mailbox_id: 23,
            generation: Generation(2),
        };
        let user = DirectFacts {
            domain_id: Some(7),
            user_id: 19,
            user_generation: Generation(2),
            guest: false,
            user_impersonated: false,
            user_agent: false,
            mailbox_actor: 19,
            mailbox_id: 23,
            mailbox_generation: Generation(2),
            mailbox_impersonated: false,
            mailbox_agent: false,
            can_read: true,
        };
        assert_eq!(user.verify(b), Ok(()));
        for bad in [
            DirectFacts {
                domain_id: Some(8),
                ..user
            },
            DirectFacts {
                guest: true,
                ..user
            },
            DirectFacts {
                user_impersonated: true,
                ..user
            },
            DirectFacts {
                user_agent: true,
                ..user
            },
            DirectFacts {
                mailbox_id: 99,
                ..user
            },
            DirectFacts {
                can_read: false,
                ..user
            },
        ] {
            assert_eq!(bad.verify(b), Err(Error::AccessDenied));
        }
        let classes = BTreeSet::from(["security".to_owned()]);
        let multi = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let perms = BTreeSet::from(["compliance.read".to_owned()]);
        let imp = BTreeSet::from(["users.impersonate".to_owned()]);
        let admin = AdminFacts {
            actor: 19,
            generation: Generation(2),
            scope: Some(7),
            unconfined: true,
            roles: 1,
            sod_enforced: true,
            classes: &classes,
            permissions: &perms,
        };
        assert_eq!(admin.verify(b, 19, |_| false, |_| false), Ok(()));
        for bad in [
            AdminFacts {
                scope: None,
                ..admin
            },
            AdminFacts {
                scope: Some(8),
                ..admin
            },
            AdminFacts { roles: 0, ..admin },
            AdminFacts { roles: 2, ..admin },
            AdminFacts {
                unconfined: false,
                ..admin
            },
            AdminFacts {
                sod_enforced: false,
                ..admin
            },
            AdminFacts {
                classes: &multi,
                ..admin
            },
            AdminFacts {
                permissions: &imp,
                ..admin
            },
        ] {
            assert_eq!(
                bad.verify(b, 19, |_| false, |_| false),
                Err(Error::AccessDenied)
            );
        }
        assert_eq!(
            admin.verify(b, 19, |_| true, |_| false),
            Err(Error::AccessDenied)
        );
        assert_eq!(
            admin.verify(b, 19, |_| false, |_| true),
            Err(Error::AccessDenied)
        );
    }
}
