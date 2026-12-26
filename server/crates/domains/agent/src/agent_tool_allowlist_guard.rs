//! Process-local admission for delegated MCP calls. Keep one store per tenant,
//! serialize admission with dispatch and revocation, and never recreate a store
//! for outstanding grants. Restart and multi-host enforcement require durable
//! counters and revocations. This module has no runtime wiring.
//! Only trusted server projections may supply policies, live evidence and target
//! tenants. Domain ACLs and the existing human approval transaction still apply.
#![forbid(unsafe_code)]

use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::AgentPrincipal;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub const MAX_TENANT_GRANTS: usize = 256;
pub const MAX_STEPS: u32 = 10_000;
pub const MAX_CALLS_PER_MINUTE: usize = 120;
const MAX_LIFETIME_SECONDS: i64 = 90 * 86_400;
const MAX_TOOLS: usize = 20;

/// Agent identity is the exact client_id on the sealed principal.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub agent_id: &'a str,
    pub grant_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum Mode {
    #[default]
    ReadOnly,
    Delegated,
}

/// Immutable ceiling for the grant. Times are Unix seconds, expiry exclusive.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding<'a>,
    pub owner: ActorId,
    pub mode: Mode,
    pub tools: &'a [&'a str],
    pub issued_at: i64,
    pub expires_at: i64,
    pub max_steps: u32,
    pub calls_per_minute: usize,
}

/// Independently resolved, current grant state. Present terminal evidence even
/// when a principal can no longer be minted, via AgentToolAllowlistGuard::observe.
#[derive(Clone, Copy)]
pub struct LiveGrant<'a> {
    pub binding: Binding<'a>,
    /// Includes authoritative revocation due to replay or compromise.
    pub revoked: bool,
    pub kill_switch: bool,
    pub active: bool,
    pub mode: Mode,
}

/// Internal outcomes only. Never echo caller input or expose grant existence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    Capacity,
    Terminated,
    InvalidTime,
    StepLimit,
    RateLimit,
    /// May stage an immutable pending action only. Execution requires the
    /// existing direct human approval and single-use claim in actions.rs.
    ConfirmationRequired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Effect {
    Read,
    Local,
    Confirm,
}

// Closed catalog. No caller-provided risk hints, aliases or scope inference.
// Mixed calendar mutations can invite others or delete events, so conservatively
// require staging for the entire tool when arguments are unavailable here.
fn classify(name: &str) -> Result<(Effect, Option<&'static str>), Denial> {
    use Effect::{Confirm, Local, Read};
    Ok(match name {
        "agent_who_am_i" | "agent_action_status" => (Read, None),
        "mail_search" | "mail_get_thread" => (Read, Some("mail:read")),
        "calendar_list" | "calendar_get" | "calendar_freebusy" => (Read, Some("calendar:read")),
        "drive_search" | "drive_read_text" => (Read, Some("drive:read")),
        "chat_list_channels" | "chat_read_messages" => (Read, Some("chat:read")),
        "mail_upsert_draft" | "mail_organize" => (Local, Some("mail:write_local")),
        "drive_write_draft" => (Local, Some("drive:write_local")),
        "mail_send" | "mail_trash" => (Confirm, Some("mail:act")),
        "calendar_propose_mutate" => (Confirm, Some("calendar:act")),
        "drive_share" | "drive_delete" => (Confirm, Some("drive:act")),
        "chat_post_message" => (Confirm, Some("chat:act")),
        _ => return Err(Denial::Forbidden),
    })
}

impl Policy<'_> {
    fn validate(&self, tenant_id: i64) -> Result<(), Denial> {
        let key = self.binding;
        if key.tenant_id != tenant_id
            || key.generation.0 == 0
            || key.agent_id.is_empty()
            || key.agent_id.len() > 512
            || !key
                .agent_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*')
            || key.grant_id.len() != 36
            || parse_nonzero_uuid(key.grant_id).as_deref() != Some(key.grant_id)
            || self.issued_at < 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| (1..=MAX_LIFETIME_SECONDS).contains(&ttl))
            || !(1..=MAX_STEPS).contains(&self.max_steps)
            || !(1..=MAX_CALLS_PER_MINUTE).contains(&self.calls_per_minute)
            || !(1..=MAX_TOOLS).contains(&self.tools.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, name) in self.tools.iter().enumerate() {
            if classify(name).is_err() || self.tools.iter().take(index).any(|prior| prior == name) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Registered grants, including terminal ones, occupy their slot permanently.
/// A grant UUID cannot be reused to reset a budget or replace a latch.
pub struct AgentToolAllowlistGuard<'a> {
    tenant_id: i64,
    killed: bool,
    grants: HashMap<&'a str, Grant<'a>>,
}

impl<'a> AgentToolAllowlistGuard<'a> {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            killed: false,
            grants: HashMap::new(),
        })
    }

    pub fn register(&mut self, policy: Policy<'a>) -> Result<(), Denial> {
        if policy.binding.tenant_id != self.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        if self.killed {
            return Err(Denial::Terminated);
        }
        policy.validate(self.tenant_id)?;
        let id = policy.binding.grant_id;
        if self.grants.contains_key(id) {
            return Err(Denial::Forbidden);
        }
        if self.grants.len() >= MAX_TENANT_GRANTS {
            return Err(Denial::Capacity);
        }
        self.grants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.grants.insert(
            id,
            Grant {
                policy,
                terminated: false,
                steps: 0,
                recent: VecDeque::new(),
            },
        );
        Ok(())
    }

    /// Trusted tenant-wide shutdown, independent of individual grant events.
    pub fn kill_switch(&mut self, tenant_id: i64) -> Result<(), Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::Forbidden);
        }
        self.killed = true;
        Ok(())
    }

    // The sole lookup needed to apply a fence. Use only trusted evidence,
    // never a tool argument or a target supplied by an agent.
    fn grant(&mut self, binding: Binding<'_>) -> Result<&mut Grant<'a>, Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::Forbidden);
        }
        if self.killed {
            return Err(Denial::Terminated);
        }
        if binding.grant_id.len() != 36 {
            return Err(Denial::Forbidden);
        }
        self.grants
            .get_mut(binding.grant_id)
            .filter(|g| g.policy.binding == binding)
            .ok_or(Denial::Forbidden)
    }

    /// Apply a trusted notification independently of dispatch. A successful
    /// observation conveys no permission to execute a tool.
    pub fn observe(&mut self, live: LiveGrant<'_>) -> Result<(), Denial> {
        self.grant(live.binding)?.observe(live)
    }

    /// Check immediately before a single dispatch. A confirmation requirement
    /// consumes a step and a rate slot to bound pending-action creation.
    pub fn authorize(
        &mut self,
        live: LiveGrant<'_>,
        agent: &AgentPrincipal,
        target_tenant_id: i64,
        tool: &str,
        now: i64,
    ) -> Result<(), Denial> {
        let caller = agent.domain_id().map(|tenant_id| Caller {
            binding: Binding {
                tenant_id,
                agent_id: agent.client_id(),
                grant_id: agent.grant_id(),
                generation: agent.generation(),
            },
            owner: agent.user(),
            scopes: agent.scopes(),
        });
        self.grant(live.binding)?
            .admit(live, caller, target_tenant_id, tool, now)
    }
}

struct Grant<'a> {
    policy: Policy<'a>,
    terminated: bool,
    steps: u32,
    recent: VecDeque<i64>,
}

// Only a sealed principal supplies the live scope intersection in production.
struct Caller<'a> {
    binding: Binding<'a>,
    owner: ActorId,
    scopes: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn observe(&mut self, live: LiveGrant<'_>) -> Result<(), Denial> {
        if live.binding != self.policy.binding {
            return Err(Denial::Forbidden);
        }
        if live.kill_switch || live.revoked {
            self.terminated = true;
        }
        if self.terminated {
            return Err(Denial::Terminated);
        }
        Ok(())
    }

    fn admit(
        &mut self,
        live: LiveGrant<'_>,
        caller: Option<Caller<'_>>,
        target_tenant_id: i64,
        tool: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let caller = caller.ok_or(Denial::Forbidden)?;
        let policy = &self.policy;
        if !live.active
            || target_tenant_id != policy.binding.tenant_id
            || caller.binding != policy.binding
            || caller.owner != policy.owner
        {
            return Err(Denial::Forbidden);
        }
        if now < policy.issued_at
            || now >= policy.expires_at
            || self.recent.back().is_some_and(|&last| now < last)
        {
            return Err(Denial::InvalidTime);
        }
        let (effect, required) = classify(tool)?;
        if (effect != Effect::Read
            && (policy.mode == Mode::ReadOnly || live.mode == Mode::ReadOnly))
            || caller.scopes.is_empty()
            || caller.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || caller
                .scopes
                .iter()
                .any(|s| !ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
            || required.is_some_and(|scope| !caller.scopes.contains(scope))
            || !policy.tools.contains(&tool)
        {
            return Err(Denial::Forbidden);
        }
        self.charge(now)?;
        match effect {
            Effect::Read | Effect::Local => Ok(()),
            Effect::Confirm => Err(Denial::ConfirmationRequired),
        }
    }

    fn charge(&mut self, now: i64) -> Result<(), Denial> {
        let next = self
            .steps
            .checked_add(1)
            .filter(|&steps| steps <= self.policy.max_steps)
            .ok_or(Denial::StepLimit)?;
        let cutoff = now.checked_sub(60).ok_or(Denial::InvalidTime)?;
        if self.recent.front().is_some_and(|&first| first <= cutoff) {
            // Reuse a slot. No fallible operation follows removal.
            while self.recent.front().is_some_and(|&first| first <= cutoff) {
                self.recent.pop_front();
            }
        } else {
            if self.recent.len() >= self.policy.calls_per_minute {
                return Err(Denial::RateLimit);
            }
            self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.recent.push_back(now);
        self.steps = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: Binding<'static> = Binding {
        tenant_id: 7,
        agent_id: "assistant",
        grant_id: "00000000-0000-4000-8000-000000000001",
        generation: Generation(2),
    };
    const OTHER: Binding<'static> = Binding {
        grant_id: "00000000-0000-4000-8000-000000000002",
        ..KEY
    };
    const LIVE: LiveGrant<'static> = LiveGrant {
        binding: KEY,
        active: true,
        revoked: false,
        kill_switch: false,
        mode: Mode::Delegated,
    };
    const READ: &str = "mail_search";
    const LOCAL: &str = "mail_upsert_draft";
    const SEND: &str = "mail_send";

    fn policy() -> Policy<'static> {
        Policy {
            binding: KEY,
            owner: ActorId::new(41).unwrap(),
            mode: Mode::Delegated,
            tools: &[READ, LOCAL, SEND],
            issued_at: 10,
            expires_at: 1000,
            max_steps: 3,
            calls_per_minute: 2,
        }
    }

    fn store(policy: Policy<'_>) -> AgentToolAllowlistGuard<'_> {
        let mut guard = AgentToolAllowlistGuard::new(KEY.tenant_id).unwrap();
        guard.register(policy).unwrap();
        guard
    }

    fn caller(scopes: &BTreeSet<String>) -> Caller<'_> {
        Caller {
            binding: KEY,
            owner: policy().owner,
            scopes,
        }
    }

    fn call(
        grant: &mut Grant<'_>,
        live: LiveGrant<'_>,
        tool: &str,
        now: i64,
    ) -> Result<(), Denial> {
        let scopes = ALL_SUPPORTED_SCOPES.iter().map(|s| s.to_string()).collect();
        grant.admit(live, Some(caller(&scopes)), KEY.tenant_id, tool, now)
    }

    #[test]
    fn terminal_evidence_and_existing_latches_precede_every_nonterminal_check() {
        for now in [i64::MIN, -1, 9, 10, 1000, i64::MAX] {
            for revoked in [false, true] {
                let mut guard = store(policy());
                let grant = guard.grant(KEY).unwrap();
                let terminal = LiveGrant {
                    revoked,
                    kill_switch: !revoked,
                    active: false,
                    ..LIVE
                };
                assert_eq!(grant.admit(terminal, None, 99, "*", now), Err(Terminated));
                assert_eq!(
                    call(
                        grant,
                        LiveGrant {
                            active: false,
                            ..LIVE
                        },
                        "*",
                        -1
                    ),
                    Err(Terminated)
                );
                assert_eq!(call(grant, LIVE, READ, 11), Err(Terminated));
                assert_eq!(grant.steps, 0);
                assert!(guard.register(policy()).is_err());
            }
        }
    }

    #[test]
    fn every_binding_component_is_required_for_access_and_for_revocation() {
        let mut guard = store(policy());
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        for foreign in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                agent_id: "Assistant",
                ..KEY
            },
            OTHER,
            Binding {
                generation: Generation(1),
                ..KEY
            },
        ] {
            assert!(guard.grant(foreign).is_err());
            let grant = guard.grant(KEY).unwrap();
            let wrong = LiveGrant {
                binding: foreign,
                ..LIVE
            };
            assert_eq!(call(grant, wrong, READ, 10), Err(Forbidden));
            assert_eq!(
                grant.observe(LiveGrant {
                    revoked: true,
                    ..wrong
                }),
                Err(Forbidden)
            );
            let actor = Caller {
                binding: foreign,
                ..caller(&scopes)
            };
            assert_eq!(grant.admit(LIVE, Some(actor), 7, READ, 10), Err(Forbidden));
        }
        let grant = guard.grant(KEY).unwrap();
        let wrong_owner = Caller {
            owner: ActorId::new(42).unwrap(),
            ..caller(&scopes)
        };
        assert_eq!(grant.admit(LIVE, None, 7, READ, 10), Err(Forbidden));
        assert_eq!(
            grant.admit(LIVE, Some(wrong_owner), 7, READ, 10),
            Err(Forbidden)
        );
        assert_eq!(
            grant.admit(LIVE, Some(caller(&scopes)), 8, READ, 10),
            Err(Forbidden)
        );
        assert_eq!(
            call(
                grant,
                LiveGrant {
                    active: false,
                    ..LIVE
                },
                READ,
                10
            ),
            Err(Forbidden)
        );
        assert_eq!(grant.steps, 0);
        assert_eq!(
            grant.admit(LIVE, Some(caller(&scopes)), 7, READ, 10),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_is_never_clamped_or_partially_installed() {
        assert!(AgentToolAllowlistGuard::new(0).is_err());
        let mut guard = AgentToolAllowlistGuard::new(7).unwrap();
        let p = policy();
        for invalid in [
            Policy { max_steps: 0, ..p },
            Policy {
                max_steps: MAX_STEPS + 1,
                ..p
            },
            Policy {
                calls_per_minute: 0,
                ..p
            },
            Policy {
                calls_per_minute: MAX_CALLS_PER_MINUTE + 1,
                ..p
            },
            Policy { tools: &[], ..p },
            Policy {
                tools: &[READ, READ],
                ..p
            },
            Policy {
                tools: &[READ; MAX_TOOLS + 1],
                ..p
            },
            Policy { issued_at: -1, ..p },
            Policy {
                expires_at: p.issued_at,
                ..p
            },
            Policy {
                expires_at: i64::MIN,
                ..p
            },
            Policy {
                expires_at: p.issued_at + MAX_LIFETIME_SECONDS + 1,
                ..p
            },
        ] {
            assert_eq!(guard.register(invalid), Err(InvalidPolicy));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                agent_id: "",
                ..KEY
            },
            Binding {
                agent_id: "*",
                ..KEY
            },
            Binding {
                agent_id: "client\u{115f}",
                ..KEY
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..KEY
            },
            Binding {
                grant_id: "00000000-0000-4000-8000-00000000000A",
                ..KEY
            },
        ] {
            assert_eq!(guard.register(Policy { binding, ..p }), Err(InvalidPolicy));
        }
        assert!(guard.grants.is_empty());
        guard.register(p).unwrap();
    }

    #[test]
    fn only_exact_catalog_and_allowlist_members_are_eligible() {
        let mut guard = store(policy());
        let grant = guard.grant(KEY).unwrap();
        let long = "x".repeat(4096);
        for name in [
            "",
            "*",
            "mail_*",
            "admin_read",
            "security_list",
            "billing_get",
            "device_wipe",
            "compliance_search",
            "MAIL_SEARCH",
            "mail_search ",
            "mail_search\0",
            "mail_search\u{85}",
            "mail_search\u{202e}",
            "mail_search\u{200b}",
            "mail_search\u{115f}",
            "mail_search\u{1160}",
            "mail_search\u{3164}",
            "mail_search\u{ffa0}",
            "mail_search\u{fe0f}",
            "mail_search\u{e0100}",
            "mail_search\u{e0fff}",
            &long,
        ] {
            let tools = [READ, name];
            let mut empty = AgentToolAllowlistGuard::new(7).unwrap();
            assert_eq!(
                empty.register(Policy {
                    tools: &tools,
                    ..policy()
                }),
                Err(InvalidPolicy)
            );
            assert_eq!(call(grant, LIVE, name, 10), Err(Forbidden));
        }
        assert_eq!(call(grant, LIVE, "mail_get_thread", 10), Err(Forbidden));
        assert_eq!(grant.steps, 0);
    }

    #[test]
    fn live_intersection_and_both_read_only_ceilings_apply() {
        let mut guard = store(policy());
        let grant = guard.grant(KEY).unwrap();
        for scopes in [
            BTreeSet::new(),
            BTreeSet::from(["mail:*".to_owned()]),
            BTreeSet::from(["drive:read".to_owned()]),
            BTreeSet::from(["mail:read".to_owned(), "*".to_owned()]),
        ] {
            assert_eq!(
                grant.admit(LIVE, Some(caller(&scopes)), 7, READ, 10),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["mail:read".to_owned()]);
        let mut restricted = store(Policy {
            mode: Mode::default(),
            ..policy()
        });
        for tool in [LOCAL, SEND] {
            assert_eq!(
                grant.admit(LIVE, Some(caller(&read)), 7, tool, 10),
                Err(Forbidden)
            );
            assert_eq!(
                call(
                    grant,
                    LiveGrant {
                        mode: Mode::ReadOnly,
                        ..LIVE
                    },
                    tool,
                    10
                ),
                Err(Forbidden)
            );
            assert_eq!(
                call(restricted.grant(KEY).unwrap(), LIVE, tool, 10),
                Err(Forbidden)
            );
        }
        assert_eq!(call(restricted.grant(KEY).unwrap(), LIVE, READ, 10), Ok(()));
        assert_eq!(call(grant, LIVE, LOCAL, 10), Ok(()));
    }

    #[test]
    fn external_destructive_and_mixed_actions_can_only_be_staged() {
        for (tool, scope) in [
            (SEND, "mail:act"),
            ("mail_trash", "mail:act"),
            ("calendar_propose_mutate", "calendar:act"),
            ("drive_delete", "drive:act"),
            ("drive_share", "drive:act"),
            ("chat_post_message", "chat:act"),
        ] {
            let tools = [tool];
            let mut guard = store(Policy {
                tools: &tools,
                ..policy()
            });
            let grant = guard.grant(KEY).unwrap();
            let scopes = BTreeSet::from([scope.to_owned()]);
            assert_eq!(
                grant.admit(LIVE, Some(caller(&scopes)), 7, tool, 10),
                Err(ConfirmationRequired)
            );
            assert_eq!(call(grant, LIVE, tool, 11), Err(ConfirmationRequired));
            assert_eq!(call(grant, LIVE, tool, 12), Err(RateLimit));
            assert_eq!(grant.steps, 2);
        }
    }

    #[test]
    fn sliding_window_and_lifetime_budget_are_shared_across_tools() {
        let mut guard = store(policy());
        guard
            .register(Policy {
                binding: OTHER,
                ..policy()
            })
            .unwrap();
        let grant = guard.grant(KEY).unwrap();
        for now in [i64::MIN, -1, 9, 1000, i64::MAX] {
            assert_eq!(call(grant, LIVE, READ, now), Err(InvalidTime));
        }
        assert_eq!(call(grant, LIVE, READ, 10), Ok(()));
        assert_eq!(call(grant, LIVE, SEND, 59), Err(ConfirmationRequired));
        assert_eq!(call(grant, LIVE, LOCAL, 58), Err(InvalidTime));
        assert_eq!(call(grant, LIVE, LOCAL, 69), Err(RateLimit));
        assert_eq!(call(grant, LIVE, LOCAL, 70), Ok(()));
        assert_eq!(call(grant, LIVE, READ, 999), Err(StepLimit));
        assert_eq!(grant.steps, 3);
        let other = guard.grant(OTHER).unwrap();
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        let actor = Caller {
            binding: OTHER,
            ..caller(&scopes)
        };
        assert_eq!(
            other.admit(
                LiveGrant {
                    binding: OTHER,
                    ..LIVE
                },
                Some(actor),
                7,
                READ,
                10
            ),
            Ok(())
        );
    }

    #[test]
    fn exhausted_budget_cannot_wrap_or_mask_revocation() {
        let mut guard = store(policy());
        let grant = guard.grant(KEY).unwrap();
        grant.steps = u32::MAX;
        assert_eq!(call(grant, LIVE, READ, 10), Err(StepLimit));
        assert_eq!(grant.steps, u32::MAX);
        assert!(grant.recent.is_empty());
        let revoked = LiveGrant {
            revoked: true,
            ..LIVE
        };
        assert_eq!(call(grant, revoked, READ, 10), Err(Terminated));
        assert_eq!(guard.observe(LIVE), Err(Terminated));
        let binding = Binding {
            generation: Generation(3),
            ..KEY
        };
        assert_eq!(
            guard.register(Policy {
                binding,
                ..policy()
            }),
            Err(Forbidden)
        );
        assert_eq!(guard.observe(LIVE), Err(Terminated));
    }

    #[test]
    fn capacity_and_tenant_shutdown_cannot_recycle_revoked_slots() {
        let ids: Vec<_> = (1..=MAX_TENANT_GRANTS)
            .map(|n| format!("00000000-0000-4000-8000-{n:012x}"))
            .collect();
        let mut guard = AgentToolAllowlistGuard::new(7).unwrap();
        for id in &ids {
            let binding = Binding {
                grant_id: id,
                ..KEY
            };
            guard
                .register(Policy {
                    binding,
                    ..policy()
                })
                .unwrap();
        }
        assert_eq!(
            guard.observe(LiveGrant {
                revoked: true,
                ..LIVE
            }),
            Err(Terminated)
        );
        let binding = Binding {
            grant_id: "00000000-0000-4000-8000-ffffffffffff",
            ..KEY
        };
        assert_eq!(
            guard.register(Policy {
                binding,
                ..policy()
            }),
            Err(Capacity)
        );
        assert_eq!(guard.kill_switch(8), Err(Forbidden));
        assert!(guard.grant(OTHER).is_ok());
        guard.kill_switch(7).unwrap();
        assert!(matches!(guard.grant(OTHER), Err(Terminated)));
        assert_eq!(guard.register(policy()), Err(Terminated));
    }
}
