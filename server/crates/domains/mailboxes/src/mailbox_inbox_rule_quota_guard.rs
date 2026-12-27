//! Preflight a complete Inbox Rules replacement under the mailbox write lock.
//! Keep one guard per trusted binding, including across retries. Restore the
//! tenant ban, terminal fences and outstanding operation keys or rotate the
//! generation on state loss. The reducer must recheck the same evidence at
//! commit. This module performs no I/O and grants no delivery authority.
#![forbid(unsafe_code)]

use crate::auto_forward_loop_guard as routing;
use crate::inbox_rule_quota::InboxRule;
pub use crate::inbox_rule_quota::{Action, ExternalForwarding, RulesQuota};
pub use crate::recoverable_items::Hold;
pub use crate::shared_inbox_rule_cap_guard::{MAX_ACTIONS_PER_RULE, MAX_RULES};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_TIME: i64 = 253_402_300_799;
const MAX_NAME_BYTES: usize = 200;
pub const MAX_REPLAYS: usize = 1024;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test below checks the complete projection.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Trusted limits and verified, exact DNS domains for this tenant.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_rules: usize,
    pub max_bytes: u64,
    pub external: ExternalForwarding,
    pub internal_domains: &'a [&'a str],
}

/// Report every known protection even on a partial read. Missing evidence
/// never establishes clearance. Downstream contains all effective edges
/// reachable after expansion, excluding the rules being replaced.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub primary_address: &'a str,
    pub downstream: Option<&'a [routing::Forward<'a>]>,
}

/// Server-decoded rule. Expand groups and aliases to one action per primary
/// destination. Reject unknown actions before admission. Local payloads must
/// be encoded local actions only. Charge everything outside the name, subject
/// and action payloads (including framing, flags and links) in overhead_bytes.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub id: i64,
    pub next_rule_id: Option<i64>,
    pub name: &'a str,
    pub subject: Option<&'a str>,
    pub actions: &'a [Action<'a>],
    pub overhead_bytes: u64,
}

/// Complete post-write inventory, including disabled and shadowed rules.
/// None means missing or truncated. Bind the server-issued operation digest
/// and its exclusive expiry to this exact replacement before calling.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub rules: Option<&'a [Rule<'a>]>,
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

pub enum Authority<'a> {
    Owner(&'a MailboxPrincipal),
    Admin(&'a AdminPrincipal),
}

/// Internal diagnostics only. Use a uniform refusal outside the trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidRule,
    DuplicateRule,
    RuleLimit,
    ByteLimit,
    ExternalBlocked,
    ForwardingLoop,
    HopLimit,
    TooManyForwards,
    Replay,
    Capacity,
}

struct Session {
    identity: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
}

impl Session {
    fn require_direct_user(
        self,
        binding: Binding,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.identity != (binding.user_id, binding.generation)
            || authority != self.identity
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Writer<'a> {
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn check(self, tenant: i64, global_any: impl FnOnce(&[&str]) -> bool) -> Result<(), Denial> {
        let [write] = crate::USERS_CREATE;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrestricted grant on another role cannot lift an OU limit.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[write]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Authority<'_> {
    fn authorize(self, user: &UserPrincipal, binding: Binding) -> Result<(), Denial> {
        let identity = match &self {
            Self::Owner(m) => (m.actor(), m.generation()),
            Self::Admin(a) => (a.actor(), a.generation()),
        };
        Session {
            identity: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
        .require_direct_user(binding, identity)?;
        match self {
            Self::Owner(m) => {
                if m.mailbox() != binding.mailbox_id
                    || !m.authority().is_owner()
                    || m.impersonator().is_some()
                    || m.agent_grant_id().is_some()
                {
                    return Err(Denial::Forbidden);
                }
                Ok(())
            }
            Self::Admin(admin) => Writer {
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .check(binding.tenant_id, |wanted| admin.global_any(wanted)),
        }
    }
}

struct ReplayKey {
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct MailboxInboxRuleQuotaGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: bool,
    last_now: i64,
    used: Vec<ReplayKey>,
}

impl MailboxInboxRuleQuotaGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: false,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless. Matching evidence can strengthen a terminal fence even
    /// when no principal is available. Quarantine is transient.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds. Success
    /// consumes this operation key and returns the combined serialized bytes.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        authority: Authority<'_>,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<u64, Denial> {
        self.check(live, request, now, |binding| {
            authority.authorize(user, binding)
        })
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<u64, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if !(self.last_now..=MAX_TIME).contains(&now)
            || request.expires_at <= now
            || request.expires_at > MAX_TIME
        {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id, live.primary_address)?;

        // A valid tenant ban survives even a denied write. Never purge keys
        // until the corresponding clock advance is also committed.
        self.held_floor |= policy.external == ExternalForwarding::Block;
        self.last_now = now;
        self.used.retain(|key| key.expires_at > now);
        let digest = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }
        let mut replay = false;
        for key in &self.used {
            replay |= key.digest == digest;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }

        let rules = request.rules.ok_or(Denial::Unavailable)?;
        let bytes = policy.check_rules(live, rules, self.held_floor)?;
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(ReplayKey {
            digest,
            expires_at: request.expires_at,
        });
        Ok(bytes)
    }
}

impl Policy<'_> {
    fn routing(&self, block: bool) -> routing::Policy<'_> {
        routing::Policy {
            tenant_id: self.tenant_id,
            internal_domains: self.internal_domains,
            external: if block {
                ExternalForwarding::Block
            } else {
                self.external
            },
            max_hops: routing::MAX_HOPS,
        }
    }

    fn validate(&self, tenant: i64, primary: &str) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_RULES).contains(&self.max_rules)
            || RulesQuota::from_bytes(self.max_bytes).is_err()
        {
            return Err(Denial::InvalidPolicy);
        }
        // Validate the whole directory before latching anything. Routing
        // excludes IP literals and applies url::Host::parse via authz.
        routing::evaluate(tenant, &self.routing(false), &[])?;
        for (index, domain) in self.internal_domains.iter().enumerate() {
            if self
                .internal_domains
                .iter()
                .take(index)
                .any(|d| d.eq_ignore_ascii_case(domain))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        // A syntactically valid directory can still belong to a different
        // mailbox. Check the source even for an empty or local-only rule set.
        if primary.len() > 254 {
            return Err(Denial::InvalidRule);
        }
        let (local, domain) = primary.split_once('@').ok_or(Denial::InvalidRule)?;
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
        {
            return Err(Denial::InvalidRule);
        }
        if !self
            .internal_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_rules(
        &self,
        live: &Snapshot<'_>,
        rules: &[Rule<'_>],
        block: bool,
    ) -> Result<u64, Denial> {
        if rules.len() > self.max_rules {
            return Err(Denial::RuleLimit);
        }
        let downstream = live.downstream.ok_or(Denial::Unavailable)?;
        if downstream.len() > routing::MAX_FORWARDS {
            return Err(Denial::TooManyForwards);
        }
        let mut links = HashMap::new();
        links
            .try_reserve(rules.len())
            .map_err(|_| Denial::Capacity)?;
        let mut total = 0u64;
        let mut edge_count = downstream.len();
        for rule in rules {
            if rule.id <= 0 {
                return Err(Denial::InvalidRule);
            }
            if links.insert(rule.id, rule.next_rule_id).is_some() {
                return Err(Denial::DuplicateRule);
            }
            total = total
                .checked_add(rule.measure()?)
                .ok_or(Denial::ByteLimit)?;
            if total > self.max_bytes {
                return Err(Denial::ByteLimit);
            }
            let targets = rule.actions.iter().filter_map(destination).count();
            edge_count = edge_count
                .checked_add(targets)
                .filter(|&n| n <= routing::MAX_FORWARDS)
                .ok_or(Denial::TooManyForwards)?;
        }
        // At most MAX_RULES hops per start. A longer walk necessarily
        // repeats an ID. Reject dangling references as well as cycles.
        for &next in links.values() {
            let mut cursor = next;
            for _ in 0..links.len() {
                let Some(id) = cursor else { break };
                cursor = *links.get(&id).ok_or(Denial::InvalidRule)?;
            }
            if cursor.is_some() {
                return Err(Denial::ForwardingLoop);
            }
        }

        let mut edges = Vec::new();
        edges
            .try_reserve_exact(edge_count)
            .map_err(|_| Denial::Capacity)?;
        // All downstream edges are effective. Source precedence must not
        // suppress an exit or a loop on another branch of this graph.
        for edge in downstream {
            edges.push(routing::Forward {
                source: routing::Source::User,
                ..*edge
            });
        }
        for rule in rules {
            for target in rule.actions.iter().filter_map(destination) {
                edges.push(routing::Forward {
                    tenant_id: self.tenant_id,
                    mailbox: live.primary_address,
                    target,
                    source: routing::Source::User,
                });
            }
        }
        routing::evaluate(self.tenant_id, &self.routing(block), &edges)?;
        Ok(total)
    }
}

fn destination<'a>(action: &Action<'a>) -> Option<&'a str> {
    match action {
        Action::Local(_) => None,
        Action::ForwardTo(to) | Action::ForwardAsAttachmentTo(to) | Action::RedirectTo(to) => {
            Some(to)
        }
    }
}

fn valid_text(value: &str, limit: usize) -> bool {
    value.len() <= limit
        && !value.trim_matches(' ').is_empty()
        && !value.chars().any(|c| c != ' ' && c.is_whitespace())
        && validate_unfolded_value(value).is_ok()
}

impl Rule<'_> {
    fn measure(&self) -> Result<u64, Denial> {
        if !valid_text(self.name, MAX_NAME_BYTES)
            || !(1..=MAX_ACTIONS_PER_RULE).contains(&self.actions.len())
            || self.actions.iter().any(|action| match action {
                Action::Local(bytes) => bytes.is_empty(),
                _ => destination(action).is_none_or(|to| to.len() > 254),
            })
        {
            return Err(Denial::InvalidRule);
        }
        // The subject, like the name and SMTP destinations, is UTF-16LE
        // including a terminating NUL. Count original text without trimming.
        let mut overhead_bytes = self.overhead_bytes;
        if let Some(subject) = self.subject {
            if !valid_text(subject, MAX_FIELD_BYTES) {
                return Err(Denial::InvalidRule);
            }
            let units =
                u64::try_from(subject.encode_utf16().count()).map_err(|_| Denial::ByteLimit)?;
            overhead_bytes = units
                .checked_add(1)
                .and_then(|n| n.checked_mul(2))
                .and_then(|bytes| bytes.checked_add(overhead_bytes))
                .ok_or(Denial::ByteLimit)?;
        }
        InboxRule {
            name: self.name,
            conditions: &[],
            exceptions: &[],
            actions: self.actions,
            overhead_bytes,
            enabled: true,
            priority: 0,
            stop_processing: false,
        }
        .estimate_bytes()
        .map_err(|_| Denial::ByteLimit)
    }
}

impl From<routing::Denial> for Denial {
    fn from(reason: routing::Denial) -> Self {
        use routing::Denial as Route;
        match reason {
            Route::InvalidScope => Self::Forbidden,
            Route::InvalidPolicy => Self::InvalidPolicy,
            Route::InvalidMailbox | Route::InvalidTarget => Self::InvalidRule,
            Route::ExternalBlocked => Self::ExternalBlocked,
            Route::ForwardingLoop => Self::ForwardingLoop,
            Route::HopLimit => Self::HopLimit,
            Route::TooManyForwards => Self::TooManyForwards,
            Route::AllocationFailed => Self::Capacity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_rules: 2,
        max_bytes: RulesQuota::MIN_BYTES,
        internal_domains: &["example.test"],
        external: ExternalForwarding::Allow,
    };
    const BLOCK: Policy<'static> = Policy {
        external: ExternalForwarding::Block,
        ..POLICY
    };
    const PRIMARY: &str = "owner@example.test";
    const INTERNAL: &str = "next@EXAMPLE.test";
    const EXTERNAL: &str = "other@sub.example.test";
    const RULE: Rule<'static> = Rule {
        id: 1,
        next_rule_id: None,
        name: "A",
        subject: None,
        actions: &[Action::Local(b"x")],
        overhead_bytes: 0,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: Some(State::Active),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(POLICY),
            primary_address: PRIMARY,
            downstream: Some(&[]),
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            rules: Some(&[RULE]),
            operation_sha256: [1; 32],
            expires_at: 100,
        }
    }

    fn owner(b: Binding) -> Result<(), Denial> {
        let identity = (b.user_id, b.generation);
        Session {
            identity,
            domain: Some(b.tenant_id),
            direct: true,
        }
        .require_direct_user(b, identity)
    }

    fn replace(rules: &[Rule<'_>]) -> Result<u64, Denial> {
        MailboxInboxRuleQuotaGuard::new(binding())?.check(
            &live(),
            Request {
                rules: Some(rules),
                ..request()
            },
            0,
            owner,
        )
    }

    #[test]
    fn binding_precedes_observation_and_disclosure() -> Result<(), Denial> {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                MailboxInboxRuleQuotaGuard::new(invalid),
                Err(Forbidden)
            ));
        }
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: ActorId::new(5).unwrap(),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(3).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = MailboxInboxRuleQuotaGuard::new(b)?;
            let wrong = Request {
                binding: foreign,
                ..request()
            };
            let other = Snapshot {
                binding: foreign,
                ..held
            };
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..live()
            };
            assert_eq!(g.check(&held, wrong, 0, owner), Err(Forbidden));
            assert_eq!(g.check(&quarantine, wrong, 0, owner), Err(Forbidden));
            assert_eq!(g.observe(&other), Err(Forbidden));
            assert_eq!(g.terminal, None);
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.check(&live(), wrong, 0, owner), Err(Forbidden));
            assert_eq!(g.check(&other, request(), 0, owner), Err(Forbidden));
            assert_eq!(g.observe(&live()), Err(LegalHold));
        }
        Ok(())
    }

    #[test]
    fn clockless_fences_only_strengthen_even_without_authority() -> Result<(), Denial> {
        let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
        let mut evidence = Snapshot {
            policy: None,
            ..live()
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
        ] {
            evidence.state = Some(state);
            assert_eq!(
                g.check(&evidence, request(), i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
        }
        evidence.locked = Some(true);
        assert_eq!(g.observe(&evidence), Err(Locked));
        evidence.immutable = Some(true);
        assert_eq!(g.observe(&evidence), Err(Immutable));
        evidence.hold = Some(Hold::Litigation);
        assert_eq!(g.observe(&evidence), Err(LegalHold));
        assert_eq!(g.observe(&live()), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() -> Result<(), Denial> {
        let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
        let quarantined = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        let missing = Request {
            rules: None,
            ..request()
        };
        for snapshot in [
            quarantined,
            Snapshot {
                policy: None,
                ..live()
            },
            live(),
        ] {
            for now in [-1, 0, i64::MAX] {
                assert_eq!(
                    g.check(&snapshot, missing, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantined)?;
        assert_eq!(g.check(&quarantined, request(), 0, owner), Err(Quarantined));
        for incomplete in [
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                downstream: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&incomplete, request(), 0, owner), Err(Unavailable));
        }
        assert_eq!(g.check(&live(), missing, 0, owner), Err(Unavailable));
        assert_eq!(g.check(&live(), request(), 0, owner), Ok(5));
        Ok(())
    }

    #[test]
    fn direct_identity_domain_and_generation_must_all_match() {
        let b = binding();
        let identity = (b.user_id, b.generation);
        let session = || Session {
            identity,
            domain: Some(b.tenant_id),
            direct: true,
        };
        for bad in [
            Session {
                domain: None,
                ..session()
            },
            Session {
                domain: Some(8),
                ..session()
            },
            Session {
                direct: false,
                ..session()
            },
            Session {
                identity: (b.user_id, Generation(5)),
                ..session()
            },
            Session {
                identity: (ActorId::new(9).unwrap(), b.generation),
                ..session()
            },
        ] {
            let other = bad.identity;
            assert_eq!(bad.require_direct_user(b, other), Err(Forbidden));
        }
        assert_eq!(
            session().require_direct_user(b, (b.user_id, Generation(0))),
            Err(Forbidden)
        );
        assert_eq!(session().require_direct_user(b, identity), Ok(()));
    }

    #[test]
    fn admin_requires_exact_system_class_and_bound_write_reach() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, rows) = source.split_once("const PERM_CLASSES:").unwrap();
        let (rows, _) = rows.split_once("];").unwrap();
        let canonical: BTreeSet<_> = rows
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        let set = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let system = set(&["system"]);
        let permissions = set(&["users.create"]);
        let writer = || Writer {
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&system),
            permissions: &permissions,
        };
        assert_eq!(writer().check(7, |_| false), Ok(()));
        assert_eq!(
            Writer {
                permissions: &set(SYSTEM_PERMISSIONS),
                ..writer()
            }
            .check(7, |_| false),
            Ok(())
        );
        for bad in [
            Writer {
                classes: None,
                ..writer()
            },
            Writer {
                classes: Some(&set(&["security"])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["system", "audit"])),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.read"]),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.create", "users.impersonate"]),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.create", "mail.security"]),
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
        ] {
            assert_eq!(bad.check(7, |_| true), Err(Forbidden));
        }
        for (roles, admin_scope) in [(2, Some(7)), (1, None)] {
            let restricted = || Writer {
                roles,
                admin_scope,
                ..writer()
            };
            assert_eq!(restricted().check(7, |_| false), Err(Forbidden));
            assert_eq!(restricted().check(7, |p| p == ["users.create"]), Ok(()));
        }
    }

    #[test]
    fn invalid_policy_and_time_do_not_latch_or_reclaim() -> Result<(), Denial> {
        let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
        let first = Request {
            expires_at: 5,
            ..request()
        };
        g.check(&live(), first, 1, owner)?;
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..BLOCK
            }),
            Some(Policy {
                max_rules: 0,
                ..BLOCK
            }),
            Some(Policy {
                max_rules: MAX_RULES + 1,
                ..BLOCK
            }),
            Some(Policy {
                max_bytes: RulesQuota::MIN_BYTES - 1,
                ..BLOCK
            }),
            Some(Policy {
                max_bytes: RulesQuota::MAX_BYTES + 1,
                ..BLOCK
            }),
            Some(Policy {
                max_bytes: u64::MAX,
                ..BLOCK
            }),
            Some(Policy {
                internal_domains: &[],
                ..BLOCK
            }),
            Some(Policy {
                internal_domains: &["different.test"],
                ..BLOCK
            }),
            Some(Policy {
                internal_domains: &["example.test", "EXAMPLE.test"],
                ..BLOCK
            }),
            Some(Policy {
                internal_domains: &["example.test", "0x8.0x80808"],
                ..BLOCK
            }),
            Some(Policy {
                internal_domains: &["example.test", "xn--a.test"],
                ..BLOCK
            }),
        ] {
            let invalid = Snapshot { policy, ..live() };
            assert_eq!(g.check(&invalid, request(), 50, owner), Err(InvalidPolicy));
        }
        let banned = Snapshot {
            policy: Some(BLOCK),
            ..live()
        };
        for now in [-1, 0, MAX_TIME + 1, i64::MAX] {
            assert_eq!(g.check(&banned, request(), now, owner), Err(InvalidTime));
        }
        assert_eq!(
            g.check(&banned, request(), 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.held_floor, g.used.len()), (1, false, 1));
        assert_eq!(g.check(&live(), first, 1, owner), Err(Replay));
        Ok(())
    }

    #[test]
    fn exact_combined_serialization_and_count_are_inclusive() {
        // Five bytes for RULE. The second has two UTF-16 surrogate pairs,
        // two terminators and a one-byte local action.
        let large = Rule {
            id: 2,
            name: "\u{1f4e4}",
            subject: Some("\u{1f4e5}"),
            overhead_bytes: POLICY.max_bytes - 18,
            ..RULE
        };
        assert_eq!(replace(&[RULE, large]), Ok(POLICY.max_bytes));
        assert_eq!(replace(&[RULE, large, RULE]), Err(RuleLimit));
        for overhead_bytes in [large.overhead_bytes + 1, u64::MAX, u64::MAX - 13] {
            assert_eq!(
                replace(&[
                    RULE,
                    Rule {
                        overhead_bytes,
                        ..large
                    }
                ]),
                Err(ByteLimit)
            );
        }
        assert_eq!(replace(&[]), Ok(0));
        let forward = Rule {
            actions: &[Action::RedirectTo(INTERNAL)],
            ..RULE
        };
        assert_eq!(replace(&[forward]), Ok(4 + 2 * (INTERNAL.len() as u64 + 1)));
        assert_eq!(
            replace(&[Rule {
                actions: &[],
                ..RULE
            }]),
            Err(InvalidRule)
        );
        assert_eq!(
            replace(&[Rule {
                actions: &[Action::Local(&[])],
                ..RULE
            }]),
            Err(InvalidRule)
        );
        let many = [Action::Local(b"x"); MAX_ACTIONS_PER_RULE + 1];
        assert_eq!(
            replace(&[Rule {
                actions: &many,
                ..RULE
            }]),
            Err(InvalidRule)
        );
    }

    #[test]
    fn duplicate_dangling_and_cyclic_ids_are_rejected() {
        let link = Rule {
            next_rule_id: Some(2),
            ..RULE
        };
        let end = Rule { id: 2, ..RULE };
        assert_eq!(replace(&[link, end]), Ok(10));
        assert_eq!(replace(&[link, link]), Err(DuplicateRule));
        assert_eq!(replace(&[Rule { id: 0, ..RULE }]), Err(InvalidRule));
        assert_eq!(replace(&[link]), Err(InvalidRule));
        assert_eq!(
            replace(&[Rule {
                next_rule_id: Some(1),
                ..RULE
            }]),
            Err(ForwardingLoop)
        );
        assert_eq!(
            replace(&[
                link,
                Rule {
                    next_rule_id: Some(1),
                    ..end
                }
            ]),
            Err(ForwardingLoop)
        );
    }

    #[test]
    fn every_external_action_is_blocked_even_after_policy_relaxation() -> Result<(), Denial> {
        let banned = Snapshot {
            policy: Some(BLOCK),
            ..live()
        };
        for action in [
            Action::ForwardTo(EXTERNAL),
            Action::ForwardAsAttachmentTo(EXTERNAL),
            Action::RedirectTo(EXTERNAL),
        ] {
            let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
            let actions = [action];
            let rules = [Rule {
                actions: &actions,
                ..RULE
            }];
            replace(&rules)?;
            let req = Request {
                rules: Some(&rules),
                ..request()
            };
            assert_eq!(g.check(&banned, req, 2, owner), Err(ExternalBlocked));
            assert_eq!(g.check(&live(), req, 2, owner), Err(ExternalBlocked));
            assert_eq!(g.check(&live(), req, 1, owner), Err(InvalidTime));
            assert!(g.used.is_empty());
        }
        Ok(())
    }

    #[test]
    fn internal_hops_cannot_hide_loops_or_external_exits() -> Result<(), Denial> {
        let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
        let rules = [Rule {
            actions: &[Action::RedirectTo(INTERNAL)],
            ..RULE
        }];
        let req = Request {
            rules: Some(&rules),
            ..request()
        };
        let banned = Snapshot {
            policy: Some(BLOCK),
            ..live()
        };
        for (target, denial) in [
            ("OWNER@example.test", ForwardingLoop),
            (EXTERNAL, ExternalBlocked),
            ("bad@0x8.0x80808", InvalidRule),
        ] {
            let edges = [routing::Forward {
                tenant_id: 7,
                mailbox: INTERNAL,
                target,
                source: routing::Source::Admin,
            }];
            let snapshot = Snapshot {
                downstream: Some(&edges),
                ..banned
            };
            assert_eq!(g.check(&snapshot, req, 0, owner), Err(denial));
        }
        g.check(&banned, req, 0, owner)?;
        let self_target = Rule {
            actions: &[Action::ForwardTo("OWNER@EXAMPLE.test")],
            ..RULE
        };
        assert_eq!(replace(&[self_target]), Err(ForwardingLoop));
        Ok(())
    }

    #[test]
    fn unsafe_text_never_reaches_quota_or_diagnostics() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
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
            let text = format!("private{c}detail");
            let target = format!("{text}@example.test");
            let actions = [Action::ForwardTo(&target)];
            for rule in [
                Rule {
                    name: &text,
                    ..RULE
                },
                Rule {
                    subject: Some(&text),
                    ..RULE
                },
                Rule {
                    actions: &actions,
                    ..RULE
                },
            ] {
                assert_eq!(format!("{:?}", replace(&[rule])), "Err(InvalidRule)");
            }
        }
        assert_eq!(
            replace(&[Rule {
                name: "   ",
                ..RULE
            }]),
            Err(InvalidRule)
        );
        assert_eq!(
            replace(&[Rule {
                name: &"x".repeat(MAX_NAME_BYTES + 1),
                ..RULE
            }]),
            Err(InvalidRule)
        );
    }

    #[test]
    fn replay_keys_are_independent_and_only_expired_slots_are_reclaimed() -> Result<(), Denial> {
        let mut g = MailboxInboxRuleQuotaGuard::new(binding())?;
        let zero = Request {
            operation_sha256: [0; 32],
            ..request()
        };
        assert_eq!(g.check(&live(), zero, 0, owner), Err(Forbidden));
        let short = Request {
            expires_at: 2,
            ..request()
        };
        g.check(&live(), short, 0, owner)?;
        let other = Request {
            operation_sha256: [2; 32],
            ..request()
        };
        g.check(&live(), other, 0, owner)?;
        assert_eq!(g.check(&live(), request(), 1, owner), Err(Replay));
        assert_eq!(g.check(&live(), short, 2, owner), Err(InvalidTime));
        assert_eq!(g.check(&live(), other, 2, owner), Err(Replay));
        assert_eq!(g.used.len(), 1);
        assert_eq!(g.check(&live(), short, 1, owner), Err(InvalidTime));
        for id in 1..MAX_REPLAYS {
            use sha2::Digest;
            let pending = Request {
                operation_sha256: Sha256::digest(id.to_le_bytes()).into(),
                expires_at: 3,
                ..request()
            };
            g.check(&live(), pending, 2, owner)?;
        }
        assert_eq!(g.check(&live(), request(), 2, owner), Err(Capacity));
        g.check(&live(), request(), 3, owner)?;
        assert_eq!(g.used.len(), 2);
        assert_eq!(g.check(&live(), other, 3, owner), Err(Replay));
        Ok(())
    }
}
