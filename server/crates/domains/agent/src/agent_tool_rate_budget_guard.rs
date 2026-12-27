//! Process-local preflight for supervised tool runs. Serialize registration,
//! authority events and admission for all runs of a tenant under one lock.
//! Supply fresh, independently sealed owner/admin and agent principals at the
//! supervisor, never an admin on the agent protocol surface. Dispatch only
//! after admission and the existing tool ACL, schema and confirmation checks.
//!
//! Start with verified empty usage. Restore charges, run IDs and fences on
//! state loss or fail closed. Use trusted monotonic milliseconds and server
//! snapshots only. Never expose denial details outside the supervisor.
#![forbid(unsafe_code)]

use crate::agent_tool_allowlist_pin_guard::MAX_TOOLS;
use crate::agent_tool_scope_pin_guard::MAX_ARGUMENT_BYTES;
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::{AdminPrincipal, AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub use crate::agent_rate_budget_guard::{MAX_TENANT_EVENTS, MAX_WINDOW_MS};
pub const MAX_ACTIVE_RUNS: usize = 256;
const SECOND_MS: i64 = 1_000;
const POLICY_WRITE: &str = "access.policy_write";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub run_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_calls_per_second: usize,
    pub burst: usize,
    pub cost_micros: u64,
}

impl Limits {
    fn within(self, ceiling: Self) -> bool {
        (1..=ceiling.max_calls_per_second).contains(&self.max_calls_per_second)
            && (1..=ceiling.burst).contains(&self.burst)
            && self.burst <= self.max_calls_per_second
            && (1..=ceiling.cost_micros).contains(&self.cost_micros)
    }
}

/// All three windows slide independently. Durations are fixed for the ledger.
/// A live ceiling can only tighten, with run limits held separately per run.
#[derive(Clone, Copy)]
pub struct Policy {
    pub burst_window_ms: i64,
    pub cost_window_ms: i64,
    pub per_tenant: Limits,
    pub per_run: Limits,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..SECOND_MS).contains(&self.burst_window_ms)
            || !(SECOND_MS..=MAX_WINDOW_MS).contains(&self.cost_window_ms)
            || self.burst_window_ms != ceiling.burst_window_ms
            || self.cost_window_ms != ceiling.cost_window_ms
            || self.per_tenant.max_calls_per_second > MAX_TENANT_EVENTS
            || i64::try_from(self.per_tenant.cost_micros).is_err()
            || !self.per_tenant.within(ceiling.per_tenant)
            || !self.per_run.within(ceiling.per_run)
            || !self.per_run.within(self.per_tenant)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted inventory with the full reservation price of one dispatch.
#[derive(Clone, Copy)]
pub struct Tool<'a> {
    pub name: &'a str,
    pub schema_sha256: [u8; 32],
    pub cost_micros: u64,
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
    pub eligible: bool,
    pub quarantined: bool,
    pub policy: Policy,
    pub tools: &'a [Tool<'a>],
}

/// Dispatcher metadata only. Compute the digest over the exact resolved
/// schema, and supply all required scopes, independently of agent arguments.
/// Each new dispatch (including a retry) needs a new positive sequence.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub sequence: i64,
    pub tool: &'a str,
    pub schema_sha256: [u8; 32],
    pub required_scopes: &'a [&'a str],
    pub argument_bytes: usize,
}

/// Ordered from lowest to highest precedence, including across observations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Fence {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidTool,
    InvalidUsage,
    Replay,
    RateLimit,
    BurstLimit,
    CostLimit,
    Capacity,
    Overflow,
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test below protects this cross-family projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    POLICY_WRITE,
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    agent: (ActorId, Generation),
    agent_domain: Option<i64>,
    scopes: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.admin != self.user
            || self.agent != self.user
            || self.agent_domain != self.domain
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, request: Request<'_>, eligible: bool) -> Result<(), Denial> {
        self.require_direct_user(request.binding)?;
        let required = request.required_scopes;
        // No global override. Multiple assignments cannot prove the write
        // itself is unrestricted within this tenant.
        if !eligible
            || self.admin_scope != Some(request.binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(POLICY_WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || self.scopes.is_empty()
            || self.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || self
                .scopes
                .iter()
                .any(|s| s.len() > 32 || !ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
            || required.len() > self.scopes.len()
            || required.iter().enumerate().any(|(i, &scope)| {
                scope.len() > 32
                    || !self.scopes.contains(scope)
                    || required.iter().take(i).any(|&prior| prior == scope)
            })
            || minimum_scope(request.tool)?.is_some_and(|s| !required.contains(&s))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact closed MCP names exclude whitespace, controls and invisible Unicode.
// As in the allowlist guard, mixed calendar mutations require act.
fn minimum_scope(name: &str) -> Result<Option<&'static str>, Denial> {
    if name.len() > 64 {
        return Err(Denial::InvalidTool);
    }
    Ok(Some(match name {
        "agent_who_am_i" | "agent_action_status" => return Ok(None),
        "mail_search" | "mail_get_thread" => "mail:read",
        "mail_upsert_draft" | "mail_organize" => "mail:write_local",
        "mail_send" | "mail_trash" => "mail:act",
        "calendar_list" | "calendar_get" | "calendar_freebusy" => "calendar:read",
        "calendar_propose_mutate" => "calendar:act",
        "drive_search" | "drive_read_text" => "drive:read",
        "drive_write_draft" => "drive:write_local",
        "drive_share" | "drive_delete" => "drive:act",
        "chat_list_channels" | "chat_read_messages" => "chat:read",
        "chat_post_message" => "chat:act",
        _ => return Err(Denial::InvalidTool),
    }))
}

type Pin = CtOutput<Sha256>;

impl Request<'_> {
    fn price(self, tools: &[Tool<'_>]) -> Result<u64, Denial> {
        if self.argument_bytes > MAX_ARGUMENT_BYTES {
            return Err(Denial::InvalidUsage);
        }
        if !(1..=MAX_TOOLS).contains(&tools.len()) {
            return Err(Denial::InvalidTool);
        }
        let mut price = None;
        for (i, tool) in tools.iter().enumerate() {
            minimum_scope(tool.name)?;
            let pin = Pin::new(tool.schema_sha256.into());
            if pin == Pin::new([0; 32].into())
                || tools.iter().take(i).any(|t| t.name == tool.name)
                || tool.cost_micros == 0
                || i64::try_from(tool.cost_micros).is_err()
            {
                return Err(Denial::InvalidTool);
            }
            if tool.name == self.tool && pin == Pin::new(self.schema_sha256.into()) {
                price = Some(tool.cost_micros);
            }
        }
        price.ok_or(Denial::InvalidTool)
    }
}

struct Run {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Limits,
    last_sequence: i64,
}

struct Charge {
    run_id: i64,
    at: i64,
    cost_micros: u64,
}

#[derive(Default)]
struct Usage {
    calls: usize,
    burst: usize,
    cost_micros: u64,
}

impl Usage {
    fn add(&mut self, age: i64, burst_ms: i64, cost: u64) -> Result<(), Denial> {
        if age < SECOND_MS {
            self.calls = self.calls.checked_add(1).ok_or(Denial::Overflow)?;
        }
        if age < burst_ms {
            self.burst = self.burst.checked_add(1).ok_or(Denial::Overflow)?;
        }
        self.cost_micros = self.cost_micros.checked_add(cost).ok_or(Denial::Overflow)?;
        Ok(())
    }

    fn check(self, limits: Limits) -> Result<(), Denial> {
        if self.calls > limits.max_calls_per_second {
            return Err(Denial::RateLimit);
        }
        if self.burst > limits.burst {
            return Err(Denial::BurstLimit);
        }
        if self.cost_micros > limits.cost_micros {
            return Err(Denial::CostLimit);
        }
        Ok(())
    }
}

pub struct AgentToolRateBudgetGuard {
    tenant_id: i64,
    ceiling: Policy,
    runs: HashMap<i64, Run>,
    highest_run_id: i64,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl AgentToolRateBudgetGuard {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate(ceiling)?;
        Ok(Self {
            tenant_id,
            ceiling,
            runs: HashMap::new(),
            highest_run_id: 0,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Register in increasing server issuance order. A retired ID can never
    /// be rebound to erase a fence or reset a replay sequence.
    pub fn register(&mut self, binding: Binding) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.run_id <= self.highest_run_id
            || binding.run_id == i64::MAX
            || binding.generation == Generation(0)
        {
            return Err(Denial::WrongBinding);
        }
        if self.runs.len() >= MAX_ACTIVE_RUNS {
            return Err(Denial::Capacity);
        }
        self.runs.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.runs.insert(
            binding.run_id,
            Run {
                binding,
                terminal: None,
                held_floor: self.ceiling.per_run,
                last_sequence: 0,
            },
        );
        self.highest_run_id = binding.run_id;
        Ok(())
    }

    fn matching(&mut self, key: Binding) -> Result<&mut Run, Denial> {
        self.runs
            .get_mut(&key.run_id)
            .filter(|run| run.binding == key)
            .ok_or(Denial::WrongBinding)
    }

    /// A trusted close releases the run slot without forgiving tenant usage.
    pub fn retire(&mut self, key: Binding) -> Result<(), Denial> {
        self.matching(key)?;
        self.runs.remove(&key.run_id);
        Ok(())
    }

    /// Clockless authority feed. No allocation, policy evaluation or grant
    /// of dispatch authority, even if the principals can no longer be minted.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        let run = self.matching(live.binding)?;
        let evidence = if live.legal_hold {
            Some(Fence::LegalHold)
        } else if live.immutable {
            Some(Fence::Immutable)
        } else if live.locked {
            Some(Fence::Locked)
        } else if live.compromised {
            Some(Fence::Compromised)
        } else if live.revoked {
            Some(Fence::Revoked)
        } else if live.disabled {
            Some(Fence::Disabled)
        } else {
            None
        };
        run.terminal = run.terminal.max(evidence);
        if let Some(reason) = run.terminal {
            return Err(Denial::Fenced(reason));
        }
        Ok(())
    }

    /// Reserve one invocation at both scopes. No refund on dispatch failure.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        agent: &AgentPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Access {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(SECURITY_PERMISSIONS),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            agent: (agent.user(), agent.generation()),
            agent_domain: agent.domain_id(),
            scopes: agent.scopes(),
        })
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<(), Denial> {
        if request.binding != live.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        access().authorize(request, live.eligible)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let run = self
            .runs
            .get_mut(&live.binding.run_id)
            .ok_or(Denial::WrongBinding)?;
        let policy = live.policy;
        policy.validate(Policy {
            per_run: run.held_floor,
            ..self.ceiling
        })?;
        if now < 0 || now < self.last_now || now.checked_add(policy.cost_window_ms).is_none() {
            return Err(Denial::InvalidTime);
        }
        if request.sequence <= run.last_sequence || request.sequence == i64::MAX {
            return Err(Denial::Replay);
        }
        let cost = request.price(live.tools)?;
        let start = now
            .checked_sub(policy.cost_window_ms)
            .ok_or(Denial::InvalidTime)?;

        // Only validated attempts advance policy and clock. Keep tightened
        // limits even on quota refusal. A refused call spends no sequence.
        self.last_now = now;
        self.ceiling.per_tenant = policy.per_tenant;
        run.held_floor = policy.per_run;
        while self.charges.front().is_some_and(|e| e.at <= start) {
            self.charges.pop_front();
        }
        if self.charges.len() >= MAX_TENANT_EVENTS {
            return Err(Denial::Capacity);
        }

        // One ordered log, so neither scope can be charged independently.
        // The cost window covers both shorter intervals (now - width, now].
        let mut tenant = Usage::default();
        let mut local = Usage::default();
        for charge in &self.charges {
            let age = now.checked_sub(charge.at).ok_or(Denial::InvalidTime)?;
            tenant.add(age, policy.burst_window_ms, charge.cost_micros)?;
            if charge.run_id == live.binding.run_id {
                local.add(age, policy.burst_window_ms, charge.cost_micros)?;
            }
        }
        tenant.add(0, policy.burst_window_ms, cost)?;
        local.add(0, policy.burst_window_ms, cost)?;
        tenant.check(policy.per_tenant)?;
        local.check(policy.per_run)?;
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            run_id: live.binding.run_id,
            at: now,
            cost_micros: cost,
        });
        run.last_sequence = request.sequence;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const LIMITS: Policy = Policy {
        burst_window_ms: 100,
        cost_window_ms: 2_000,
        per_run: Limits {
            max_calls_per_second: 3,
            burst: 2,
            cost_micros: 10,
        },
        per_tenant: Limits {
            max_calls_per_second: 5,
            burst: 3,
            cost_micros: 15,
        },
    };
    const SEARCH: Tool<'static> = Tool {
        name: "mail_search",
        schema_sha256: [7; 32],
        cost_micros: 1,
    };

    fn key(run_id: i64) -> Binding {
        Binding {
            tenant_id: 7,
            run_id,
            user_id: ActorId::new(run_id).unwrap(),
            generation: Generation(3),
        }
    }

    fn live(id: i64) -> Live<'static> {
        Live {
            binding: key(id),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            eligible: true,
            quarantined: false,
            policy: LIMITS,
            tools: &[SEARCH],
        }
    }

    fn request(id: i64, sequence: i64) -> Request<'static> {
        Request {
            binding: key(id),
            sequence,
            tool: SEARCH.name,
            schema_sha256: SEARCH.schema_sha256,
            required_scopes: &["mail:read"],
            argument_bytes: MAX_ARGUMENT_BYTES,
        }
    }

    fn guard() -> AgentToolRateBudgetGuard {
        let mut guard = AgentToolRateBudgetGuard::new(7, LIMITS).unwrap();
        guard.register(key(1)).unwrap();
        guard.register(key(2)).unwrap();
        guard
    }

    fn check(
        guard: &mut AgentToolRateBudgetGuard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let identity = (live.binding.user_id, live.binding.generation);
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([POLICY_WRITE.to_owned()]);
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        guard.check(live, request, now, || Access {
            user: identity,
            domain: Some(7),
            direct: true,
            admin: identity,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
            agent: identity,
            agent_domain: Some(7),
            scopes: &scopes,
        })
    }

    fn charge(
        g: &mut AgentToolRateBudgetGuard,
        id: i64,
        seq: i64,
        now: i64,
        cost: u64,
    ) -> Result<(), Denial> {
        let tools = [Tool {
            cost_micros: cost,
            ..SEARCH
        }];
        check(
            g,
            Live {
                tools: &tools,
                ..live(id)
            },
            request(id, seq),
            now,
        )
    }

    #[test]
    fn binding_precedes_observation_and_all_latches() {
        let mut g = guard();
        let key1 = key(1);
        let evidence = Live {
            revoked: true,
            quarantined: true,
            ..live(1)
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..key1
            },
            Binding { run_id: 2, ..key1 },
            Binding {
                user_id: key(2).user_id,
                ..key1
            },
            Binding {
                generation: Generation(0),
                ..key1
            },
            Binding {
                generation: Generation(4),
                ..key1
            },
        ] {
            let other = Request {
                binding: foreign,
                ..request(1, 1)
            };
            let foreign_live = Live {
                binding: foreign,
                ..evidence
            };
            assert_eq!(g.observe(foreign_live), Err(WrongBinding));
            assert_eq!(g.retire(foreign), Err(WrongBinding));
            assert_eq!(check(&mut g, foreign_live, other, 0), Err(WrongBinding));
            assert_eq!(check(&mut g, evidence, other, 0), Err(WrongBinding));
            assert_eq!(
                check(&mut g, foreign_live, request(1, 1), 0),
                Err(WrongBinding)
            );
        }
        assert_eq!(charge(&mut g, 1, 1, 0, 1), Ok(()));
        assert_eq!(
            check(
                &mut g,
                Live {
                    quarantined: true,
                    ..live(1)
                },
                request(2, 1),
                0
            ),
            Err(WrongBinding)
        );
        assert_eq!(g.observe(evidence), Err(Fenced(Fence::Revoked)));
        assert_eq!(check(&mut g, live(1), request(2, 1), 0), Err(WrongBinding));
        assert_eq!(charge(&mut g, 2, 1, 0, 1), Ok(()));
    }

    #[test]
    fn terminal_precedence_is_clockless_and_monotone() {
        let mut g = guard();
        let mut state = Live {
            disabled: true,
            eligible: false,
            quarantined: true,
            policy: Policy {
                cost_window_ms: 0,
                ..LIMITS
            },
            tools: &[],
            ..live(1)
        };
        for reason in [
            Fence::Disabled,
            Fence::Revoked,
            Fence::Compromised,
            Fence::Locked,
            Fence::Immutable,
            Fence::LegalHold,
        ] {
            match reason {
                Fence::Disabled => state.disabled = true,
                Fence::Revoked => state.revoked = true,
                Fence::Compromised => state.compromised = true,
                Fence::Locked => state.locked = true,
                Fence::Immutable => state.immutable = true,
                Fence::LegalHold => state.legal_hold = true,
            }
            assert_eq!(
                g.check(state, request(1, 1), i64::MAX, || unreachable!()),
                Err(Fenced(reason))
            );
            assert_eq!(g.observe(live(1)), Err(Fenced(reason)));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..live(1)
                }),
                Err(Fenced(reason))
            );
        }
        assert_eq!(charge(&mut g, 2, 1, 0, 1), Ok(()));
        assert_eq!(
            g.observe(Live {
                compromised: true,
                revoked: true,
                ..live(2)
            }),
            Err(Fenced(Fence::Compromised))
        );
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn unauthorized_callers_cannot_probe_quarantine_or_invalid_inputs() {
        let mut g = guard();
        let binding = key(1);
        let who = (binding.user_id, binding.generation);
        let other = (key(2).user_id, binding.generation);
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let perms = BTreeSet::from([POLICY_WRITE.to_owned(), "users.read".to_owned()]);
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        let good = Access {
            user: who,
            domain: Some(7),
            direct: true,
            admin: who,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &perms,
            agent: who,
            agent_domain: Some(7),
            scopes: &scopes,
        };
        let bad = Live {
            quarantined: true,
            policy: Policy {
                burst_window_ms: 0,
                ..LIMITS
            },
            tools: &[],
            ..live(1)
        };
        let call = Request {
            argument_bytes: usize::MAX,
            ..request(1, 1)
        };
        for access in [
            Access {
                user: other,
                ..good
            },
            Access {
                admin: other,
                ..good
            },
            Access {
                agent: other,
                ..good
            },
            Access {
                domain: None,
                ..good
            },
            Access {
                domain: Some(8),
                ..good
            },
            Access {
                direct: false,
                ..good
            },
            Access {
                agent_domain: None,
                ..good
            },
            Access {
                admin_scope: Some(8),
                ..good
            },
            Access {
                admin_scope: None,
                ..good
            },
            Access { roles: 0, ..good },
            Access { roles: 2, ..good },
            Access {
                unconfined: false,
                ..good
            },
            Access {
                global: true,
                ..good
            },
            Access {
                classes: None,
                ..good
            },
            Access {
                classes: Some(&mixed),
                ..good
            },
        ] {
            for quarantined in [true, false] {
                assert_eq!(
                    g.check(Live { quarantined, ..bad }, call, i64::MAX, || access),
                    Err(Forbidden)
                );
            }
        }
        for extra in [
            "users.impersonate",
            "system.config",
            "audit.read",
            "access.policy_write.extra",
            "*",
        ] {
            let permissions = BTreeSet::from([POLICY_WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(
                g.check(bad, call, -1, || Access {
                    permissions: &permissions,
                    ..good
                }),
                Err(Forbidden)
            );
        }
        for required_scopes in [&["mail:act"][..], &["mail:read", "mail:read"], &["*"], &[]] {
            assert_eq!(
                g.check(
                    bad,
                    Request {
                        required_scopes,
                        ..call
                    },
                    -1,
                    || good
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check(
                Live {
                    eligible: false,
                    ..bad
                },
                call,
                -1,
                || good
            ),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(
                bad,
                Request {
                    tool: "mail_send",
                    ..call
                },
                -1,
                || good
            ),
            Err(Forbidden)
        );
        assert_eq!(g.check(bad, call, -1, || good), Err(Quarantined));
        assert_eq!(g.check(live(1), request(1, 1), 0, || good), Ok(()));
    }

    #[test]
    fn invalid_limits_clocks_and_prices_leave_floors_and_usage_untouched() {
        let mut g = guard();
        let strict = Limits {
            max_calls_per_second: 1,
            burst: 1,
            cost_micros: 1,
        };
        let policy = Policy {
            per_run: strict,
            per_tenant: strict,
            ..LIMITS
        };
        let valid = Live { policy, ..live(1) };
        for p in [
            Policy {
                burst_window_ms: 0,
                ..policy
            },
            Policy {
                burst_window_ms: SECOND_MS,
                ..policy
            },
            Policy {
                cost_window_ms: MAX_WINDOW_MS + 1,
                ..policy
            },
            Policy {
                cost_window_ms: SECOND_MS,
                ..policy
            },
            Policy {
                per_run: Limits { burst: 0, ..strict },
                ..policy
            },
            Policy {
                per_tenant: Limits {
                    cost_micros: u64::MAX,
                    ..strict
                },
                ..policy
            },
            Policy {
                per_tenant: Limits {
                    max_calls_per_second: usize::MAX,
                    ..strict
                },
                ..policy
            },
            Policy {
                per_run: Limits {
                    cost_micros: 0,
                    ..strict
                },
                ..policy
            },
            Policy {
                per_run: Limits { burst: 2, ..strict },
                ..policy
            },
            Policy {
                per_run: LIMITS.per_run,
                ..policy
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy: p, ..valid }, request(1, 1), 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, i64::MAX - 1] {
            assert_eq!(check(&mut g, valid, request(1, 1), now), Err(InvalidTime));
        }
        for price in [0, u64::MAX] {
            assert_eq!(charge(&mut g, 1, 1, 100, price), Err(InvalidTool));
        }
        assert_eq!(
            check(
                &mut g,
                valid,
                Request {
                    argument_bytes: usize::MAX,
                    ..request(1, 1)
                },
                100
            ),
            Err(InvalidUsage)
        );
        assert_eq!(charge(&mut g, 1, 1, 1, 1), Ok(()));
        assert_eq!(charge(&mut g, 2, 1, 0, 1), Err(InvalidTime));
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn exact_catalog_only_and_no_zero_or_drifting_pins() {
        let mut g = guard();
        let call = request(1, 1);
        for ch in [
            ' ',
            '\u{c}',
            '\u{a0}',
            '\u{200b}',
            '\u{2028}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("mail_search{ch}");
            let tools = [Tool {
                name: &name,
                ..SEARCH
            }];
            assert_eq!(
                check(
                    &mut g,
                    live(1),
                    Request {
                        tool: &name,
                        ..call
                    },
                    10
                ),
                Err(InvalidTool)
            );
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        tools: &tools,
                        ..live(1)
                    },
                    call,
                    10
                ),
                Err(InvalidTool)
            );
        }
        for tools in [
            &[][..],
            &[SEARCH, SEARCH],
            &[SEARCH; MAX_TOOLS + 1],
            &[Tool {
                schema_sha256: [0; 32],
                ..SEARCH
            }],
            &[Tool {
                name: "mail_send",
                ..SEARCH
            }],
        ] {
            assert_eq!(
                check(&mut g, Live { tools, ..live(1) }, call, 10),
                Err(InvalidTool)
            );
        }
        for schema_sha256 in [[0; 32], [8; 32]] {
            assert_eq!(
                check(
                    &mut g,
                    live(1),
                    Request {
                        schema_sha256,
                        ..call
                    },
                    10
                ),
                Err(InvalidTool)
            );
        }
        assert_eq!(
            check(
                &mut g,
                live(1),
                Request {
                    tool: "mail_send",
                    ..call
                },
                10
            ),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, live(1), call, 0), Ok(()));
    }

    #[test]
    fn burst_and_rate_slide_at_both_scopes_without_partial_spend() {
        let mut g = guard();
        assert_eq!(charge(&mut g, 1, 1, 950, 1), Ok(()));
        assert_eq!(charge(&mut g, 1, 2, 951, 1), Ok(()));
        assert_eq!(charge(&mut g, 1, 3, 1_000, 1), Err(BurstLimit));
        assert_eq!(charge(&mut g, 2, 1, 1_000, 1), Ok(()));
        assert_eq!(charge(&mut g, 2, 2, 1_049, 1), Err(BurstLimit));
        assert_eq!(charge(&mut g, 1, 3, 1_050, 1), Ok(()));
        assert_eq!(charge(&mut g, 1, 4, 1_150, 1), Err(RateLimit));
        assert_eq!(charge(&mut g, 2, 2, 1_150, 1), Ok(()));
        assert_eq!(charge(&mut g, 2, 3, 1_949, 1), Err(RateLimit));
        assert_eq!(charge(&mut g, 2, 3, 1_950, 1), Ok(()));
        assert_eq!(charge(&mut g, 1, 4, 1_951, 1), Ok(()));
        assert_eq!(g.charges.len(), 7);
    }

    #[test]
    fn exact_cost_expires_individually_and_retirement_preserves_tenant_debt() {
        let mut g = guard();
        assert_eq!(charge(&mut g, 1, 1, 0, 10), Ok(()));
        assert_eq!(charge(&mut g, 1, 2, 1, 1), Err(CostLimit));
        assert_eq!(charge(&mut g, 2, 1, 1, 5), Ok(()));
        g.retire(key(1)).unwrap();
        assert_eq!(g.register(key(1)), Err(WrongBinding));
        g.register(key(3)).unwrap();
        assert_eq!(charge(&mut g, 3, 1, 1_999, 1), Err(CostLimit));
        assert_eq!(charge(&mut g, 3, 1, 2_000, 10), Ok(()));
        assert_eq!(charge(&mut g, 2, 2, 2_001, 5), Ok(()));
        assert_eq!(g.charges.len(), 2);
    }

    #[test]
    fn checked_micro_units_at_bigint_boundary() {
        let max = i64::MAX as u64;
        let cap = Limits {
            cost_micros: max,
            ..LIMITS.per_run
        };
        let policy = Policy {
            per_tenant: cap,
            per_run: cap,
            ..LIMITS
        };
        let mut g = AgentToolRateBudgetGuard::new(7, policy).unwrap();
        g.register(key(1)).unwrap();
        for (seq, price, result) in [(1, max - 1, Ok(())), (2, 1, Ok(())), (3, 1, Err(CostLimit))] {
            let tools = [Tool {
                cost_micros: price,
                ..SEARCH
            }];
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy,
                        tools: &tools,
                        ..live(1)
                    },
                    request(1, seq),
                    100 * seq
                ),
                result
            );
        }
        let mut usage = Usage {
            cost_micros: u64::MAX,
            ..Usage::default()
        };
        assert_eq!(usage.add(0, 100, 1), Err(Overflow));
    }

    #[test]
    fn replay_and_tighter_run_limits_are_local_and_survive_expiry() {
        let mut g = guard();
        let strict = Live {
            policy: Policy {
                per_run: Limits {
                    cost_micros: 1,
                    ..LIMITS.per_run
                },
                ..LIMITS
            },
            ..live(1)
        };
        assert_eq!(charge(&mut g, 1, 0, 0, 1), Err(Replay));
        assert_eq!(charge(&mut g, 1, i64::MAX, 0, 1), Err(Replay));
        assert_eq!(check(&mut g, strict, request(1, 1), 0), Ok(()));
        assert_eq!(charge(&mut g, 2, 1, 0, 10), Ok(()));
        assert_eq!(charge(&mut g, 1, 2, 10_000, 1), Err(InvalidPolicy));
        assert_eq!(check(&mut g, strict, request(1, 2), 200), Err(CostLimit));
        assert_eq!(check(&mut g, strict, request(1, 2), 2_000), Ok(()));
        assert_eq!(check(&mut g, strict, request(1, 1), 3_000), Err(Replay));
        assert_eq!(charge(&mut g, 2, 1, 3_000, 1), Err(Replay));
        assert_eq!(charge(&mut g, 2, 2, 3_000, 1), Ok(()));
    }

    #[test]
    fn capacity_reclaims_expired_charges_and_closed_slots_without_resetting_fences() {
        let full = Limits {
            max_calls_per_second: MAX_TENANT_EVENTS,
            burst: MAX_TENANT_EVENTS,
            cost_micros: MAX_TENANT_EVENTS as u64,
        };
        let policy = Policy {
            per_tenant: full,
            per_run: full,
            ..LIMITS
        };
        let mut g = AgentToolRateBudgetGuard::new(7, policy).unwrap();
        g.register(key(1)).unwrap();
        g.register(key(2)).unwrap();
        for bad in [
            Binding {
                tenant_id: 8,
                ..key(3)
            },
            Binding {
                generation: Generation(0),
                ..key(3)
            },
            Binding {
                run_id: 0,
                ..key(3)
            },
            key(i64::MAX),
            key(2),
        ] {
            assert_eq!(g.register(bad), Err(WrongBinding));
        }
        for id in 3..=MAX_ACTIVE_RUNS as i64 {
            g.register(key(id)).unwrap();
        }
        let next = key(MAX_ACTIVE_RUNS as i64 + 1);
        assert_eq!(g.register(next), Err(Capacity));
        g.retire(key(3)).unwrap();
        g.register(next).unwrap();
        for seq in 1..=MAX_TENANT_EVENTS as i64 {
            check(&mut g, Live { policy, ..live(1) }, request(1, seq), 0).unwrap();
        }
        assert_eq!(charge(&mut g, 2, 1, 1_999, 1), Err(Capacity));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live(1)
            }),
            Err(Fenced(Fence::Revoked))
        );
        assert_eq!(charge(&mut g, 2, 1, 2_000, 1), Ok(()));
        assert_eq!(g.charges.len(), 1);
        assert_eq!(charge(&mut g, 1, 1, 2_001, 1), Err(Fenced(Fence::Revoked)));
    }
}
