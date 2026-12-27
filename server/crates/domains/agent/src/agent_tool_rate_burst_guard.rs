//! Process-local preflight for one non-reusable supervised run. Serialize
//! trusted observations, reservations and dispatch. Restore the full state
//! or retire the run on state loss. No runtime or protocol wiring.
//!
//! Use independently sealed supervisor and agent principals, server policy,
//! inventory, monotonic milliseconds and dispatcher metadata. Sequence numbers
//! increase per tool. Dispatch the exact checked call once, subject to existing
//! ACL, schema and confirmation checks. No refunds. Keep denials internal.
#![forbid(unsafe_code)]

pub use crate::agent_egress_header_strip_guard::Evidence;
pub use crate::agent_tool_allowlist_pin_guard::MAX_TOOLS;
pub use crate::agent_tool_rate_budget_guard::{Binding, Fence, Request, Tool};
pub use crate::agent_tool_scope_pin_guard::{
    MAX_ARGUMENT_BYTES, MAX_CALLS_PER_WINDOW, MAX_WINDOW_MS,
};
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::{AdminPrincipal, AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

/// Each tool has its own burst and cooldown. Cost is cumulative across the run.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_tools: &'a [&'a str],
    pub max_calls: usize,
    pub window_ms: i64,
    pub cooldown_ms: i64,
    pub max_cost_micros: u64,
    pub max_argument_bytes: usize,
    pub read_only: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub eligible: bool,
    pub policy: Policy<'a>,
    pub tools: &'a [Tool<'a>],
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
    BurstLimit,
    Cooldown,
    CostLimit,
    Capacity,
    Overflow,
}

// Stable slots independent of the order of live inventory or policy. Mixed
// calendar mutations can invite attendees or delete events and require act.
const CATALOG: [(&str, Option<&str>); MAX_TOOLS] = [
    ("agent_who_am_i", None),
    ("agent_action_status", None),
    ("mail_search", Some("mail:read")),
    ("mail_get_thread", Some("mail:read")),
    ("mail_upsert_draft", Some("mail:write_local")),
    ("mail_organize", Some("mail:write_local")),
    ("mail_send", Some("mail:act")),
    ("mail_trash", Some("mail:act")),
    ("calendar_list", Some("calendar:read")),
    ("calendar_get", Some("calendar:read")),
    ("calendar_freebusy", Some("calendar:read")),
    ("calendar_propose_mutate", Some("calendar:act")),
    ("drive_search", Some("drive:read")),
    ("drive_read_text", Some("drive:read")),
    ("drive_write_draft", Some("drive:write_local")),
    ("drive_share", Some("drive:act")),
    ("drive_delete", Some("drive:act")),
    ("chat_list_channels", Some("chat:read")),
    ("chat_read_messages", Some("chat:read")),
    ("chat_post_message", Some("chat:act")),
];

#[derive(Clone, Copy)]
struct ToolKey {
    slot: usize,
    bit: u32,
    scope: Option<&'static str>,
}

fn lookup(name: &str) -> Option<ToolKey> {
    if name.len() > 64 {
        return None;
    }
    let (slot, &(_, scope)) = CATALOG.iter().enumerate().find(|(_, (n, _))| *n == name)?;
    Some(ToolKey {
        slot,
        bit: 1u32.checked_shl(u32::try_from(slot).ok()?)?,
        scope,
    })
}

#[derive(Clone, Copy)]
struct Floor {
    allowed: u32,
    max_calls: usize,
    window_ms: i64,
    cooldown_ms: i64,
    max_cost_micros: u64,
    max_argument_bytes: usize,
    read_only: bool,
}

impl Floor {
    const CEILING: Self = Self {
        allowed: u32::MAX,
        max_calls: MAX_CALLS_PER_WINDOW,
        window_ms: 1,
        cooldown_ms: 1,
        max_cost_micros: i64::MAX as u64,
        max_argument_bytes: MAX_ARGUMENT_BYTES,
        read_only: false,
    };

    fn intersect(self, policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_TOOLS).contains(&policy.allowed_tools.len())
            || !(1..=MAX_CALLS_PER_WINDOW).contains(&policy.max_calls)
            || !(1..=MAX_WINDOW_MS).contains(&policy.window_ms)
            || !(1..=MAX_WINDOW_MS).contains(&policy.cooldown_ms)
            || !(1..=Self::CEILING.max_cost_micros).contains(&policy.max_cost_micros)
            || !(1..=MAX_ARGUMENT_BYTES).contains(&policy.max_argument_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        let read_only = self.read_only || policy.read_only;
        let mut seen = 0;
        let mut allowed = 0;
        for name in policy.allowed_tools {
            let key = lookup(name).ok_or(Denial::InvalidPolicy)?;
            if seen & key.bit != 0 {
                return Err(Denial::InvalidPolicy);
            }
            seen |= key.bit;
            if !read_only || key.scope.is_none_or(|s| s.ends_with(":read")) {
                allowed |= key.bit;
            }
        }
        allowed &= self.allowed;
        if allowed == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed,
            max_calls: self.max_calls.min(policy.max_calls),
            window_ms: self.window_ms.max(policy.window_ms),
            cooldown_ms: self.cooldown_ms.max(policy.cooldown_ms),
            max_cost_micros: self.max_cost_micros.min(policy.max_cost_micros),
            max_argument_bytes: self.max_argument_bytes.min(policy.max_argument_bytes),
            read_only,
        })
    }
}

// Security column of admin-identity's private PERM_CLASSES, including shared reads.
const POLICY_WRITE: &str = "access.policy_write";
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
        // The supervisor's session can rotate independently of the run.
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user.0 != binding.user_id
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.agent_domain != self.domain
            || self.agent != (binding.user_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, request: Request<'_>, eligible: bool) -> Result<ToolKey, Denial> {
        self.require_direct_user(request.binding)?;
        let required = request.required_scopes;
        // A second role could supply unrestricted reach for a confined grant.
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
        {
            return Err(Denial::Forbidden);
        }
        let key = lookup(request.tool).ok_or(Denial::InvalidTool)?;
        if key.scope.is_some_and(|s| !required.contains(&s)) {
            return Err(Denial::Forbidden);
        }
        Ok(key)
    }
}

fn price(tools: &[Tool<'_>], request: Request<'_>) -> Result<u64, Denial> {
    type Pin = CtOutput<Sha256>;
    let zero = Pin::new([0; 32].into());
    let requested = Pin::new(request.schema_sha256.into());
    if requested == zero || !(1..=MAX_TOOLS).contains(&tools.len()) {
        return Err(Denial::InvalidTool);
    }
    let mut seen = 0;
    let mut cost = None;
    for tool in tools {
        let key = lookup(tool.name).ok_or(Denial::InvalidTool)?;
        let pin = Pin::new(tool.schema_sha256.into());
        if seen & key.bit != 0
            || pin == zero
            || !(1..=Floor::CEILING.max_cost_micros).contains(&tool.cost_micros)
        {
            return Err(Denial::InvalidTool);
        }
        seen |= key.bit;
        if tool.name == request.tool && pin == requested {
            cost = Some(tool.cost_micros);
        }
    }
    cost.ok_or(Denial::InvalidTool)
}

#[derive(Default)]
struct ToolState {
    last_sequence: i64,
    tripped_at: Option<i64>,
    calls: VecDeque<i64>,
}

impl ToolState {
    // A later policy can lengthen the window. Only the newest K timestamps
    // within the maximum horizon can affect a cap K that can only decrease.
    fn prune(&mut self, oldest: i64, max_calls: usize) {
        while self.calls.len() > max_calls || self.calls.front().is_some_and(|&t| t <= oldest) {
            self.calls.pop_front();
        }
    }

    fn check_burst(&mut self, floor: Floor, now: i64) -> Result<(), Denial> {
        if let Some(at) = self.tripped_at {
            if now.checked_sub(at).ok_or(Denial::InvalidTime)? < floor.cooldown_ms {
                return Err(Denial::Cooldown);
            }
            self.tripped_at = None;
        }

        // With at most K samples, all K must fall in (start, now] to trip.
        let start = now
            .checked_sub(floor.window_ms)
            .ok_or(Denial::InvalidTime)?;
        if self.calls.len() == floor.max_calls && self.calls.front().is_some_and(|&t| t > start) {
            self.tripped_at = Some(now);
            return Err(Denial::BurstLimit);
        }
        Ok(())
    }
}

pub struct AgentToolRateBurstGuard {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Floor,
    last_now: i64,
    spent_micros: u64,
    tools: [ToolState; MAX_TOOLS],
}

impl AgentToolRateBurstGuard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || !(1..i64::MAX).contains(&binding.run_id)
            || binding.generation == Generation(0)
        {
            return Err(Denial::WrongBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::CEILING.intersect(policy)?,
            last_now: 0,
            spent_micros: 0,
            tools: std::array::from_fn(|_| ToolState::default()),
        })
    }

    /// Trusted clockless evidence only. A clean observation grants no authority.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let e = live.evidence;
        let fence = [
            (e.legal_hold, Fence::LegalHold),
            (e.immutable, Fence::Immutable),
            (e.locked, Fence::Locked),
            (e.compromised, Fence::Compromised),
            (e.revoked, Fence::Revoked),
            (e.disabled, Fence::Disabled),
        ]
        .into_iter()
        .find_map(|(active, reason)| active.then_some(reason));
        self.terminal = self.terminal.max(fence);
        self.terminal
            .map_or(Ok(()), |reason| Err(Denial::Fenced(reason)))
    }

    /// Reserve one dispatch. Only successful calls consume a sequence and cost.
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
            global: !admin.global_permissions().is_empty(),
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
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        let key = access().authorize(request, live.eligible)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_WINDOW_MS).is_none() {
            return Err(Denial::InvalidTime);
        }
        let oldest = now.checked_sub(MAX_WINDOW_MS).ok_or(Denial::InvalidTime)?;
        // Authorized tightening survives even a denied dispatch.
        self.held_floor = floor;
        self.last_now = now;
        for state in &mut self.tools {
            state.prune(oldest, floor.max_calls);
        }
        if floor.allowed & key.bit == 0 {
            return Err(Denial::Forbidden);
        }
        if request.argument_bytes > floor.max_argument_bytes {
            return Err(Denial::InvalidUsage);
        }
        let state = self.tools.get_mut(key.slot).ok_or(Denial::InvalidTool)?;
        if request.sequence <= state.last_sequence || request.sequence == i64::MAX {
            return Err(Denial::Replay);
        }
        let cost = price(live.tools, request)?;
        state.check_burst(floor, now)?;
        let total = self
            .spent_micros
            .checked_add(cost)
            .ok_or(Denial::Overflow)?;
        if total > floor.max_cost_micros {
            return Err(Denial::CostLimit);
        }
        if state.calls.len() == floor.max_calls {
            state.calls.pop_front();
        } else {
            state.calls.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        state.calls.push_back(now);
        state.last_sequence = request.sequence;
        self.spent_micros = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SEARCH: Tool<'static> = Tool {
        name: "mail_search",
        schema_sha256: [7; 32],
        cost_micros: 2,
    };
    const THREAD: Tool<'static> = Tool {
        name: "mail_get_thread",
        schema_sha256: [8; 32],
        cost_micros: 3,
    };
    const SEND: Tool<'static> = Tool {
        name: "mail_send",
        schema_sha256: [9; 32],
        cost_micros: 4,
    };
    const POLICY: Policy<'static> = Policy {
        allowed_tools: &[SEARCH.name, THREAD.name, SEND.name],
        max_calls: 2,
        window_ms: 10,
        cooldown_ms: 15,
        max_cost_micros: 100,
        max_argument_bytes: 128,
        read_only: false,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 13,
            user_id: ActorId::new(41).unwrap(),
            generation: Generation(3),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            evidence: Evidence::default(),
            eligible: true,
            policy: POLICY,
            tools: &[SEARCH, THREAD, SEND],
        }
    }

    fn request(tool: Tool<'static>, sequence: i64) -> Request<'static> {
        Request {
            binding: binding(),
            tool: tool.name,
            schema_sha256: tool.schema_sha256,
            required_scopes: if tool.name == SEND.name {
                &["mail:act"]
            } else {
                &["mail:read"]
            },
            argument_bytes: 8,
            sequence,
        }
    }

    fn guard() -> AgentToolRateBurstGuard {
        AgentToolRateBurstGuard::new(binding(), POLICY).unwrap()
    }

    struct Principals {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
        scopes: BTreeSet<String>,
    }

    impl Principals {
        fn new() -> Self {
            Self {
                classes: BTreeSet::from(["security".into()]),
                permissions: BTreeSet::from([POLICY_WRITE.into(), "users.read".into()]),
                scopes: BTreeSet::from(["mail:read".into(), "mail:act".into()]),
            }
        }

        fn access(&self) -> Access<'_> {
            let key = binding();
            let session = (key.user_id, Generation(5));
            Access {
                user: session,
                domain: Some(key.tenant_id),
                direct: true,
                admin: session,
                admin_scope: Some(key.tenant_id),
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
                agent: (key.user_id, key.generation),
                agent_domain: Some(key.tenant_id),
                scopes: &self.scopes,
            }
        }
    }

    fn check(
        g: &mut AgentToolRateBurstGuard,
        snapshot: Live<'_>,
        call: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let p = Principals::new();
        g.check(snapshot, call, now, || p.access())
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_install_fences() {
        let mut g = guard();
        let mut revoked = live();
        revoked.evidence.revoked = true;
        revoked.evidence.quarantined = true;
        let call = request(SEARCH, 1);
        for key in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                run_id: 14,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(42).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let other = Request {
                binding: key,
                ..call
            };
            let foreign = Live {
                binding: key,
                ..revoked
            };
            assert_eq!(g.observe(foreign), Err(WrongBinding));
            assert_eq!(check(&mut g, foreign, other, 0), Err(WrongBinding));
            assert_eq!(check(&mut g, foreign, call, 0), Err(WrongBinding));
            assert_eq!(check(&mut g, revoked, other, 0), Err(WrongBinding));
        }
        assert_eq!(check(&mut g, live(), call, 0), Ok(()));
        assert_eq!(g.observe(revoked), Err(Fenced(Fence::Revoked)));
        let foreign = Binding {
            tenant_id: 8,
            ..binding()
        };
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    binding: foreign,
                    ..call
                },
                0
            ),
            Err(WrongBinding)
        );
        for key in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                run_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                AgentToolRateBurstGuard::new(key, POLICY),
                Err(WrongBinding)
            ));
        }
    }

    #[test]
    fn clockless_evidence_upgrades_before_caller_or_policy_checks() {
        let mut g = guard();
        let mut bad = live();
        bad.eligible = false;
        bad.policy.max_calls = 0;
        bad.evidence.quarantined = true;
        bad.evidence.disabled = true;
        assert_eq!(g.observe(bad), Err(Fenced(Fence::Disabled)));
        bad.evidence.revoked = true;
        assert_eq!(g.observe(bad), Err(Fenced(Fence::Revoked)));
        bad.evidence.compromised = true;
        assert_eq!(
            g.check(bad, request(SEARCH, 1), -1, || unreachable!()),
            Err(Fenced(Fence::Compromised))
        );
        assert_eq!(g.observe(live()), Err(Fenced(Fence::Compromised)));
        bad.evidence.locked = true;
        assert_eq!(g.observe(bad), Err(Fenced(Fence::Locked)));
        bad.evidence.immutable = true;
        assert_eq!(g.observe(bad), Err(Fenced(Fence::Immutable)));
        bad.evidence.legal_hold = true;
        assert_eq!(g.observe(bad), Err(Fenced(Fence::LegalHold)));
        assert_eq!(g.observe(live()), Err(Fenced(Fence::LegalHold)));
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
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
    fn authorization_hides_quarantine_policy_clock_usage_and_inventory() {
        let mut g = guard();
        let p = Principals::new();
        let good = p.access();
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let zero = (binding().user_id, Generation(0));
        let alien = (ActorId::new(42).unwrap(), Generation(5));
        let mut bad = live();
        bad.tools = &[];
        bad.policy.window_ms = 0;
        bad.evidence.quarantined = true;
        let call = Request {
            argument_bytes: usize::MAX,
            ..request(SEARCH, 1)
        };
        for access in [
            Access {
                user: alien,
                admin: alien,
                ..good
            },
            Access {
                user: zero,
                admin: zero,
                ..good
            },
            Access {
                admin: good.agent,
                ..good
            },
            Access {
                admin: alien,
                ..good
            },
            Access {
                domain: None,
                ..good
            },
            Access {
                domain: Some(8),
                agent_domain: Some(8),
                ..good
            },
            Access {
                direct: false,
                ..good
            },
            Access {
                agent: good.user,
                ..good
            },
            Access {
                agent_domain: None,
                ..good
            },
            Access {
                admin_scope: None,
                ..good
            },
            Access {
                admin_scope: Some(8),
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
            for quarantined in [false, true] {
                bad.evidence.quarantined = quarantined;
                assert_eq!(g.check(bad, call, i64::MAX, || access), Err(Forbidden));
            }
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "*",
            "access.policy_write.extra",
        ] {
            let permissions = BTreeSet::from([POLICY_WRITE.into(), extra.into()]);
            assert_eq!(
                g.check(bad, call, -1, || Access {
                    permissions: &permissions,
                    ..good
                }),
                Err(Forbidden)
            );
        }
        let missing = BTreeSet::from(["users.read".into()]);
        assert_eq!(
            g.check(bad, call, -1, || Access {
                permissions: &missing,
                ..good
            }),
            Err(Forbidden)
        );
        for required_scopes in [
            &[][..],
            &["mail:act"],
            &["mail:read", "mail:read"],
            &["mail:read", "drive:act"],
        ] {
            assert_eq!(
                check(
                    &mut g,
                    bad,
                    Request {
                        required_scopes,
                        ..call
                    },
                    -1
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(
                &mut g,
                Live {
                    eligible: false,
                    ..bad
                },
                call,
                -1
            ),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, bad, call, -1), Err(Quarantined));
        let exact = Request {
            required_scopes: &["mail:read", "mail:act"],
            ..request(SEARCH, 1)
        };
        assert_eq!(check(&mut g, live(), exact, 0), Ok(()));
    }

    #[test]
    fn sliding_boundary_and_cooldown_are_per_tool_and_do_not_spend_retries() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), request(SEARCH, 1), 0), Ok(()));
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 6), Ok(()));
        assert_eq!(check(&mut g, live(), request(SEARCH, 3), 10), Ok(()));
        assert_eq!(check(&mut g, live(), request(SEARCH, 3), 11), Err(Replay));
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 4), 11),
            Err(BurstLimit)
        );
        let reordered = Live {
            tools: &[THREAD, SEARCH],
            ..live()
        };
        assert_eq!(check(&mut g, reordered, request(THREAD, 1), 11), Ok(()));
        assert_eq!(
            check(&mut g, reordered, request(THREAD, 1), 12),
            Err(Replay)
        );
        assert_eq!(
            check(&mut g, reordered, request(SEARCH, 4), 25),
            Err(Cooldown)
        );
        assert_eq!(check(&mut g, reordered, request(SEARCH, 4), 26), Ok(()));
        assert_eq!(g.spent_micros, 11);
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 4), MAX_WINDOW_MS),
            Err(Replay)
        );
    }

    #[test]
    fn stale_policy_cannot_roll_back_any_tightening_even_after_denial() {
        let mut g = guard();
        let tight = Live {
            policy: Policy {
                allowed_tools: &[SEARCH.name, SEND.name],
                max_calls: 1,
                window_ms: 20,
                cooldown_ms: 30,
                max_cost_micros: 4,
                max_argument_bytes: 8,
                read_only: true,
            },
            ..live()
        };
        assert_eq!(check(&mut g, live(), request(SEARCH, 1), 0), Ok(()));
        assert_eq!(check(&mut g, tight, request(THREAD, 1), 1), Err(Forbidden));
        assert_eq!(check(&mut g, live(), request(THREAD, 1), 1), Err(Forbidden));
        assert_eq!(check(&mut g, live(), request(SEND, 1), 1), Err(Forbidden));
        let large = Request {
            argument_bytes: 9,
            ..request(SEARCH, 2)
        };
        assert_eq!(check(&mut g, live(), large, 1), Err(InvalidUsage));
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 2), 19),
            Err(BurstLimit)
        );
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 48), Err(Cooldown));
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 49), Ok(()));
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 3), 69),
            Err(CostLimit)
        );
        assert_eq!(g.spent_micros, 4);
    }

    #[test]
    fn valid_disjoint_policy_cannot_commit_limits_clock_or_replay() {
        let mut g = guard();
        let mut narrowed = live();
        narrowed.policy.allowed_tools = &[SEARCH.name];
        assert_eq!(check(&mut g, narrowed, request(SEARCH, 1), 1), Ok(()));
        let mut disjoint = live();
        disjoint.policy.allowed_tools = &[THREAD.name];
        disjoint.policy.max_cost_micros = 1;
        assert!(AgentToolRateBurstGuard::new(binding(), disjoint.policy).is_ok());
        assert_eq!(
            check(&mut g, disjoint, request(SEARCH, 2), MAX_WINDOW_MS),
            Err(InvalidPolicy)
        );
        assert_eq!(check(&mut g, live(), request(SEARCH, 1), 2), Err(Replay));
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 2), Ok(()));
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 3), 2),
            Err(BurstLimit)
        );
        assert_eq!(check(&mut g, live(), request(THREAD, 1), 2), Err(Forbidden));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_state() {
        let mut g = guard();
        let tight = Policy {
            max_cost_micros: 1,
            ..POLICY
        };
        let call = request(SEARCH, 1);
        for policy in [
            Policy {
                allowed_tools: &[],
                ..tight
            },
            Policy {
                allowed_tools: &[SEARCH.name, SEARCH.name],
                ..tight
            },
            Policy {
                allowed_tools: &[SEND.name],
                read_only: true,
                ..tight
            },
            Policy {
                allowed_tools: &["*"],
                ..tight
            },
            Policy {
                max_calls: 0,
                ..tight
            },
            Policy {
                max_calls: usize::MAX,
                ..tight
            },
            Policy {
                window_ms: 0,
                ..tight
            },
            Policy {
                window_ms: i64::MAX,
                ..tight
            },
            Policy {
                cooldown_ms: -1,
                ..tight
            },
            Policy {
                cooldown_ms: i64::MAX,
                ..tight
            },
            Policy {
                max_argument_bytes: usize::MAX,
                ..tight
            },
            Policy {
                max_cost_micros: u64::MAX,
                ..tight
            },
            Policy {
                max_cost_micros: 0,
                ..tight
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, call, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, i64::MAX - 1] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: tight,
                        ..live()
                    },
                    call,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(check(&mut g, live(), call, 1), Ok(()));
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: tight,
                    ..live()
                },
                call,
                0
            ),
            Err(InvalidTime)
        );
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 1), Ok(()));
    }

    #[test]
    fn wider_window_counts_earlier_calls_and_longer_cooldown_extends_existing_trip() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), request(SEARCH, 1), 0), Ok(()));
        assert_eq!(check(&mut g, live(), request(SEARCH, 2), 10), Ok(()));
        let mut wider = live();
        wider.policy.window_ms = 20;
        let call = request(SEARCH, 3);
        assert_eq!(check(&mut g, wider, call, 19), Err(BurstLimit));
        wider.policy.cooldown_ms = 25;
        assert_eq!(check(&mut g, wider, call, 34), Err(Cooldown));
        assert_eq!(check(&mut g, live(), call, 43), Err(Cooldown));
        assert_eq!(check(&mut g, live(), call, 44), Ok(()));
    }

    #[test]
    fn reclaims_a_full_window_without_refunding_the_run_budget() {
        let mut g = guard();
        let mut snapshot = live();
        snapshot.policy.max_cost_micros = 9;
        assert_eq!(check(&mut g, snapshot, request(SEARCH, 1), 0), Ok(()));
        assert_eq!(check(&mut g, snapshot, request(SEARCH, 2), 0), Ok(()));
        assert_eq!(check(&mut g, snapshot, request(THREAD, 1), 0), Ok(()));
        assert_eq!(
            check(&mut g, live(), request(SEARCH, 3), MAX_WINDOW_MS),
            Ok(())
        );
        assert_eq!(g.tools.iter().map(|s| s.calls.len()).sum::<usize>(), 1);
        assert_eq!(
            check(&mut g, live(), request(THREAD, 1), MAX_WINDOW_MS),
            Err(Replay)
        );
        assert_eq!(
            check(&mut g, live(), request(THREAD, 2), MAX_WINDOW_MS),
            Err(CostLimit)
        );
        assert_eq!(g.spent_micros, 9);
        assert_eq!(g.tools.iter().map(|s| s.calls.len()).sum::<usize>(), 1);
    }

    #[test]
    fn short_cooldown_never_clears_an_active_window() {
        let mut snapshot = live();
        snapshot.policy.cooldown_ms = 2;
        let mut g = AgentToolRateBurstGuard::new(binding(), snapshot.policy).unwrap();
        assert_eq!(check(&mut g, snapshot, request(SEARCH, 1), 0), Ok(()));
        assert_eq!(check(&mut g, snapshot, request(SEARCH, 2), 1), Ok(()));
        let retry = request(SEARCH, 3);
        assert_eq!(check(&mut g, snapshot, retry, 2), Err(BurstLimit));
        assert_eq!(check(&mut g, snapshot, retry, 3), Err(Cooldown));
        assert_eq!(check(&mut g, snapshot, retry, 4), Err(BurstLimit));
        assert_eq!(check(&mut g, snapshot, retry, 10), Ok(()));
        assert_eq!(g.spent_micros, 6);
    }

    #[test]
    fn checked_cost_and_unusable_sequences_fail_closed() {
        let mut g = guard();
        for sequence in [-1, 0, i64::MAX] {
            assert_eq!(
                check(&mut g, live(), request(SEARCH, sequence), 0),
                Err(Replay)
            );
        }
        g.spent_micros = u64::MAX;
        assert_eq!(check(&mut g, live(), request(SEARCH, 1), 0), Err(Overflow));
        assert_eq!(g.spent_micros, u64::MAX);
        assert!(g
            .tools
            .iter()
            .all(|s| s.calls.is_empty() && s.last_sequence == 0));
    }

    #[test]
    fn exact_inventory_and_nonzero_schema_pins_are_required() {
        let mut g = guard();
        let call = request(SEARCH, 1);
        for invalid in [
            Tool {
                cost_micros: 0,
                ..THREAD
            },
            Tool {
                cost_micros: u64::MAX,
                ..THREAD
            },
            Tool {
                schema_sha256: [0; 32],
                ..THREAD
            },
            Tool {
                name: "unknown",
                ..THREAD
            },
            SEARCH,
        ] {
            let tools = &[SEARCH, invalid];
            assert_eq!(
                check(&mut g, Live { tools, ..live() }, call, 0),
                Err(InvalidTool)
            );
        }
        for tools in [&[][..], &[THREAD], &[SEARCH; MAX_TOOLS + 1]] {
            assert_eq!(
                check(&mut g, Live { tools, ..live() }, call, 0),
                Err(InvalidTool)
            );
        }
        for schema_sha256 in [[0; 32], THREAD.schema_sha256] {
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Request {
                        schema_sha256,
                        ..call
                    },
                    0
                ),
                Err(InvalidTool)
            );
        }
        for suffix in [
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("{}{suffix}", SEARCH.name);
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Request {
                        tool: &name,
                        ..call
                    },
                    0
                ),
                Err(InvalidTool)
            );
            let policy = Policy {
                allowed_tools: &[&name],
                ..POLICY
            };
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, call, 0),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, live(), call, 0), Ok(()));
    }
}
