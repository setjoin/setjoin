//! Process-local MCP admission. Serialize authority events and dispatch through
//! one roster per tenant. Restore counters and fences on state loss or retire
//! the affected generations. Only trusted server snapshots may supply pins,
//! live authority, turn numbers and confirmation. No runtime wiring.
//!
//! Dispatch the exact checked definition under the same lock. Domain ACLs,
//! argument validation and the single-use human approval transaction still
//! apply. Never forward internal denial codes to an untrusted caller.
#![forbid(unsafe_code)]

pub use crate::agent_oauth_consent_guard::Binding;
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::{AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

pub const MAX_TENANT_BINDINGS: usize = 256;
pub const MAX_TOOLS: usize = 20;
pub const MAX_INVOCATIONS_PER_TURN: usize =
    crate::agent_prompt_bound_guard::MAX_TOOL_CALLS_PER_TURN;
pub const MAX_SCHEMA_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_tools: usize,
    pub max_invocations_per_turn: usize,
}

impl Policy {
    fn validate(self, ceiling: Self, tool_count: usize) -> Result<(), Denial> {
        if !(1..=ceiling.max_tools).contains(&self.max_tools)
            || !(1..=self.max_tools).contains(&tool_count)
            || !(1..=ceiling.max_invocations_per_turn).contains(&self.max_invocations_per_turn)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Reviewed definition. Risk flags can only strengthen the catalog checks.
#[derive(Clone, Copy)]
pub struct ToolPin<'a> {
    pub name: &'a str,
    pub version: u64,
    pub schema_sha256: [u8; 32],
    pub destructive: bool,
    pub external_egress: bool,
}

#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding<'a>,
    pub ceiling: Policy,
    pub tools: &'a [ToolPin<'a>],
}

/// Positive, increasing server turn IDs. Retries and tool responses share a
/// turn. Turns without any tool calls need no entry.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub policy: Policy,
    pub turn_id: u64,
    pub eligible: bool,
    pub kill_switch: bool,
    pub revoked: bool,
}

/// The dispatcher supplies the resolved target and exact current schema bytes
/// in the same encoding used at review. Set human_confirmed only from a verified
/// direct human decision for this exact invocation, including its arguments.
pub struct Invocation<'a> {
    pub target_tenant_id: i64,
    pub name: &'a str,
    pub version: u64,
    pub schema: &'a [u8],
    pub human_confirmed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
    Revoked,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTurn,
    InvalidTool,
    VersionMismatch,
    SchemaMismatch,
    ConfirmationRequired,
    TurnLimit,
    Capacity,
}

fn validate_binding(key: Binding<'_>, tenant_id: i64) -> Result<(), Denial> {
    if key.tenant_id != tenant_id
        || key.generation == Generation(0)
        || !(1..=512).contains(&key.agent_id.len())
        || !key
            .agent_id
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'*')
    {
        return Err(Denial::WrongBinding);
    }
    Ok(())
}

// Exact MCP catalog only. No normalization, pattern matching or risk hints
// from the tool provider. Mixed calendar calls can invite or delete.
fn requirements(name: &str) -> Result<(Option<&'static str>, bool), Denial> {
    if name.len() > 64 {
        return Err(Denial::InvalidTool);
    }
    Ok(match name {
        "agent_who_am_i" | "agent_action_status" => (None, false),
        "mail_search" | "mail_get_thread" => (Some("mail:read"), false),
        "mail_upsert_draft" | "mail_organize" => (Some("mail:write_local"), false),
        "calendar_list" | "calendar_get" | "calendar_freebusy" => (Some("calendar:read"), false),
        "drive_search" | "drive_read_text" => (Some("drive:read"), false),
        "drive_write_draft" => (Some("drive:write_local"), false),
        "chat_list_channels" | "chat_read_messages" => (Some("chat:read"), false),
        "mail_send" | "mail_trash" => (Some("mail:act"), true),
        "calendar_propose_mutate" => (Some("calendar:act"), true),
        "drive_share" | "drive_delete" => (Some("drive:act"), true),
        "chat_post_message" => (Some("chat:act"), true),
        _ => return Err(Denial::InvalidTool),
    })
}

type Pin = CtOutput<Sha256>;

impl Registration<'_> {
    fn validate(self) -> Result<(), Denial> {
        self.ceiling.validate(
            Policy {
                max_tools: MAX_TOOLS,
                max_invocations_per_turn: MAX_INVOCATIONS_PER_TURN,
            },
            self.tools.len(),
        )?;
        for (index, tool) in self.tools.iter().enumerate() {
            requirements(tool.name)?;
            if tool.version == 0
                || Pin::new(tool.schema_sha256.into()) == Pin::new([0; 32].into())
                || self.tools.iter().take(index).any(|t| t.name == tool.name)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }

    fn verify(self, call: Invocation<'_>, scopes: &BTreeSet<String>) -> Result<(), Denial> {
        let (scope, needs_confirmation) = requirements(call.name)?;
        if scope.is_some_and(|s| !scopes.contains(s)) {
            return Err(Denial::Forbidden);
        }
        let tool = self
            .tools
            .iter()
            .find(|t| t.name == call.name)
            .ok_or(Denial::InvalidTool)?;
        if call.version != tool.version {
            return Err(Denial::VersionMismatch);
        }
        if !(1..=MAX_SCHEMA_BYTES).contains(&call.schema.len()) {
            return Err(Denial::SchemaMismatch);
        }
        // Recompute at use. Equality to the validated nonzero pin excludes
        // zero observations as well as drift under the same version.
        let observed = Pin::new(Sha256::digest(call.schema));
        if observed != Pin::new(tool.schema_sha256.into()) {
            return Err(Denial::SchemaMismatch);
        }
        if (needs_confirmation || tool.destructive || tool.external_egress) && !call.human_confirmed
        {
            return Err(Denial::ConfirmationRequired);
        }
        Ok(())
    }
}

// Private projection of the two independently sealed principals.
struct Caller<'a> {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent_backed: bool,
    agent: Binding<'a>,
    scopes: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(&self, key: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(key.tenant_id)
            || self.user_id != key.user_id
            || self.generation != key.generation
            || self.guest
            || self.impersonated
            || self.agent_backed
            || self.agent != key
            || self.scopes.is_empty()
            || self.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || self
                .scopes
                .iter()
                .any(|s| s.len() > 32 || !ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Slot<'a> {
    registration: Registration<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    turn_id: u64,
    invocations: usize,
}

pub struct AgentToolAllowlistPinGuard<'a> {
    tenant_id: i64,
    slots: Vec<Slot<'a>>,
}

impl<'a> AgentToolAllowlistPinGuard<'a> {
    /// One immutable registration per agent/user pair. No call can allocate
    /// another slot, replace pins or evict another user's counters or stops.
    pub fn new(tenant_id: i64, roster: &[Registration<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        let mut slots: Vec<Slot<'a>> = Vec::new();
        slots
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &registration in roster {
            let key = registration.binding;
            validate_binding(key, tenant_id)?;
            if slots.iter().any(|slot| {
                let other = slot.registration.binding;
                key.agent_id == other.agent_id && key.user_id == other.user_id
            }) {
                return Err(Denial::WrongBinding);
            }
            registration.validate()?;
            slots.push(Slot {
                registration,
                terminal: None,
                last_now: 0,
                turn_id: 0,
                invocations: 0,
            });
        }
        Ok(Self { tenant_id, slots })
    }

    /// Clockless trusted notifications also work when principal minting fails.
    /// Success here conveys no permission to dispatch.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_binding(live).map(|_| ())
    }

    fn observe_binding(&mut self, live: Live<'_>) -> Result<&mut Slot<'a>, Denial> {
        validate_binding(live.binding, self.tenant_id)?;
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.registration.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        if live.kill_switch {
            slot.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            slot.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = slot.terminal {
            return Err(reason);
        }
        Ok(slot)
    }

    /// Charge once immediately before dispatch, including retries. Use fresh
    /// PolicyGate principals and a nondecreasing server clock. No refunds.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        agent: &AgentPrincipal,
        live: Live<'_>,
        call: Invocation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, call, now, || {
            Ok(Caller {
                domain_id: user.domain_id(),
                user_id: user.user(),
                generation: user.generation(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent_backed: user.agent_grant_id().is_some(),
                agent: Binding {
                    tenant_id: agent.domain_id().ok_or(Denial::Forbidden)?,
                    agent_id: agent.client_id(),
                    user_id: agent.user(),
                    generation: agent.generation(),
                },
                scopes: agent.scopes(),
            })
        })
    }

    fn check<'s>(
        &mut self,
        live: Live<'_>,
        call: Invocation<'_>,
        now: i64,
        principal: impl FnOnce() -> Result<Caller<'s>, Denial>,
    ) -> Result<(), Denial> {
        let slot = self.observe_binding(live)?;
        if !live.eligible || call.target_tenant_id != live.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        let caller = principal()?;
        caller.require_direct_user(live.binding)?;
        let registration = slot.registration;
        live.policy
            .validate(registration.ceiling, registration.tools.len())?;
        if now < 0 || now == i64::MAX || now < slot.last_now {
            return Err(Denial::InvalidTime);
        }
        if live.turn_id == 0 || live.turn_id < slot.turn_id {
            return Err(Denial::InvalidTurn);
        }
        let used = if live.turn_id == slot.turn_id {
            slot.invocations
        } else {
            0
        };
        let next = used
            .checked_add(1)
            .filter(|&n| n <= live.policy.max_invocations_per_turn)
            .ok_or(Denial::TurnLimit)?;
        registration.verify(call, caller.scopes)?;
        slot.last_now = now;
        slot.turn_id = live.turn_id;
        slot.invocations = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const LIMITS: Policy = Policy {
        max_tools: 2,
        max_invocations_per_turn: 2,
    };
    const SCHEMA: &[u8] = br#"{"type":"object"}"#;
    const SEARCH: Invocation<'static> = Invocation {
        target_tenant_id: 7,
        name: "mail_search",
        version: 3,
        schema: SCHEMA,
        human_confirmed: false,
    };

    fn key() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            agent_id: "assistant",
            user_id: ActorId::new(41).unwrap(),
            generation: Generation(2),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: key(),
            policy: LIMITS,
            turn_id: 1,
            eligible: true,
            kill_switch: false,
            revoked: false,
        }
    }

    fn pin() -> ToolPin<'static> {
        ToolPin {
            name: SEARCH.name,
            version: SEARCH.version,
            schema_sha256: Sha256::digest(SCHEMA).into(),
            destructive: false,
            external_egress: false,
        }
    }

    fn registration<'a>(tools: &'a [ToolPin<'a>]) -> Registration<'a> {
        Registration {
            binding: key(),
            ceiling: LIMITS,
            tools,
        }
    }

    fn guard<'a>(tools: &'a [ToolPin<'a>]) -> AgentToolAllowlistPinGuard<'a> {
        AgentToolAllowlistPinGuard::new(7, &[registration(tools)]).unwrap()
    }

    fn caller(scopes: &BTreeSet<String>) -> Caller<'_> {
        Caller {
            domain_id: Some(7),
            user_id: key().user_id,
            generation: key().generation,
            guest: false,
            impersonated: false,
            agent_backed: false,
            agent: key(),
            scopes,
        }
    }

    fn check(
        guard: &mut AgentToolAllowlistPinGuard<'_>,
        live: Live<'_>,
        call: Invocation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let scopes = ALL_SUPPORTED_SCOPES.iter().map(|s| s.to_string()).collect();
        guard.check(live, call, now, || Ok(caller(&scopes)))
    }

    #[test]
    fn registration_bounds_and_exact_binding_precede_latch_access() {
        let tools = [pin()];
        let reg = registration(&tools);
        for tenant in [0, -1, 8] {
            assert!(matches!(
                AgentToolAllowlistPinGuard::new(tenant, &[reg]),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(
            AgentToolAllowlistPinGuard::new(7, &[]),
            Err(WrongBinding)
        ));
        assert!(matches!(
            AgentToolAllowlistPinGuard::new(7, &[reg; MAX_TENANT_BINDINGS + 1]),
            Err(Capacity)
        ));
        let mut store = guard(&tools);
        let stop = Live {
            revoked: true,
            ..live()
        };
        for binding in [
            Binding {
                generation: Generation(0),
                ..key()
            },
            Binding {
                agent_id: "",
                ..key()
            },
            Binding {
                agent_id: "*",
                ..key()
            },
            Binding {
                agent_id: "bad\u{115f}",
                ..key()
            },
            Binding {
                agent_id: &"a".repeat(513),
                ..key()
            },
            Binding {
                tenant_id: 8,
                ..key()
            },
        ] {
            assert!(matches!(
                AgentToolAllowlistPinGuard::new(7, &[Registration { binding, ..reg }]),
                Err(WrongBinding)
            ));
            assert_eq!(store.observe(Live { binding, ..stop }), Err(WrongBinding));
        }
        let newer = Binding {
            generation: Generation(3),
            ..key()
        };
        assert!(matches!(
            AgentToolAllowlistPinGuard::new(
                7,
                &[
                    reg,
                    Registration {
                        binding: newer,
                        ..reg
                    }
                ]
            ),
            Err(WrongBinding)
        ));
        let foreign = [
            newer,
            Binding {
                agent_id: "Assistant",
                ..key()
            },
            Binding {
                user_id: ActorId::new(42).unwrap(),
                ..key()
            },
            Binding {
                tenant_id: 9,
                ..key()
            },
        ];
        for binding in foreign {
            assert_eq!(store.observe(Live { binding, ..stop }), Err(WrongBinding));
        }
        assert_eq!(check(&mut store, live(), SEARCH, 0), Ok(()));
        assert_eq!(store.observe(stop), Err(Revoked));
        for binding in foreign {
            assert_eq!(store.observe(Live { binding, ..live() }), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_evidence_wins_before_auth_clock_policy_and_turn() {
        let tools = [pin()];
        for now in [i64::MIN, -1, 0, i64::MAX] {
            for kill_switch in [false, true] {
                let mut store = guard(&tools);
                let invalid = Live {
                    eligible: false,
                    turn_id: 0,
                    policy: Policy {
                        max_tools: 0,
                        ..LIMITS
                    },
                    ..live()
                };
                let stop = Live {
                    kill_switch,
                    revoked: true,
                    ..invalid
                };
                let reason = if kill_switch { KillSwitch } else { Revoked };
                assert_eq!(
                    store.check(stop, SEARCH, now, || unreachable!()),
                    Err(reason)
                );
                assert_eq!(
                    store.check(invalid, SEARCH, -1, || unreachable!()),
                    Err(reason)
                );
                assert_eq!(check(&mut store, live(), SEARCH, 0), Err(reason));
                assert_eq!(
                    store.observe(Live {
                        kill_switch: true,
                        ..invalid
                    }),
                    Err(KillSwitch)
                );
                assert_eq!(
                    store.observe(Live {
                        revoked: true,
                        ..live()
                    }),
                    Err(KillSwitch)
                );
                assert_eq!(store.observe(live()), Err(KillSwitch));
            }
        }
    }

    #[test]
    fn sealed_user_agent_and_target_must_all_agree() {
        let tools = [pin()];
        let mut store = guard(&tools);
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        let other = ActorId::new(42).unwrap();
        for actor in [
            Caller {
                domain_id: None,
                ..caller(&scopes)
            },
            Caller {
                domain_id: Some(8),
                ..caller(&scopes)
            },
            Caller {
                user_id: other,
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(0),
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(1),
                ..caller(&scopes)
            },
            Caller {
                guest: true,
                ..caller(&scopes)
            },
            Caller {
                impersonated: true,
                ..caller(&scopes)
            },
            Caller {
                agent_backed: true,
                ..caller(&scopes)
            },
        ] {
            assert_eq!(
                store.check(live(), SEARCH, 99, || Ok(actor)),
                Err(Forbidden)
            );
        }
        for agent in [
            Binding {
                tenant_id: 8,
                ..key()
            },
            Binding {
                agent_id: "Assistant",
                ..key()
            },
            Binding {
                user_id: other,
                ..key()
            },
            Binding {
                generation: Generation(0),
                ..key()
            },
            Binding {
                generation: Generation(3),
                ..key()
            },
        ] {
            let actor = Caller {
                agent,
                ..caller(&scopes)
            };
            assert_eq!(
                store.check(live(), SEARCH, 99, || Ok(actor)),
                Err(Forbidden)
            );
        }
        for names in [
            vec![],
            vec!["mail:act"],
            vec!["mail:*"],
            vec!["mail:read", "users.impersonate"],
        ] {
            let invalid = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                store.check(live(), SEARCH, 99, || Ok(caller(&invalid))),
                Err(Forbidden)
            );
        }
        let wrong = Invocation {
            target_tenant_id: 8,
            ..SEARCH
        };
        assert_eq!(check(&mut store, live(), wrong, 99), Err(Forbidden));
        assert_eq!(
            check(
                &mut store,
                Live {
                    eligible: false,
                    ..live()
                },
                SEARCH,
                99
            ),
            Err(Forbidden)
        );
        assert_eq!(
            store.check(live(), SEARCH, 0, || Ok(caller(&scopes))),
            Ok(())
        );
    }

    #[test]
    fn tool_names_are_exact_at_registration_and_dispatch() {
        let tools = [pin()];
        let mut store = guard(&tools);
        for name in [
            "",
            "*",
            "mail_*",
            "mail_?earch",
            "mail_search ",
            "MAIL_SEARCH",
            "users.impersonate",
            "mail_\0search",
            "mail_\u{c}search",
            "mail_\u{85}search",
            "mail_\u{a0}search",
            "mail_\u{202e}search",
            "mail_\u{200b}search",
            "mail_\u{115f}search",
            "mail_\u{1160}search",
            "mail_\u{3164}search",
            "mail_\u{ffa0}search",
            "mail_\u{fe00}search",
            "mail_\u{fe0f}search",
            "mail_\u{e0100}search",
            "mail_\u{e01ef}search",
            &"a".repeat(65),
        ] {
            let bad = [ToolPin { name, ..pin() }];
            assert!(matches!(
                AgentToolAllowlistPinGuard::new(7, &[registration(&bad)]),
                Err(InvalidTool)
            ));
            let call = Invocation {
                name,
                human_confirmed: true,
                ..SEARCH
            };
            assert_eq!(check(&mut store, live(), call, 99), Err(InvalidTool));
        }
        let unlisted = Invocation {
            name: "mail_get_thread",
            ..SEARCH
        };
        assert_eq!(check(&mut store, live(), unlisted, 99), Err(InvalidTool));
        assert_eq!(check(&mut store, live(), SEARCH, 0), Ok(()));
    }

    #[test]
    fn no_ambiguous_pin_or_version_or_schema_substitution() {
        let duplicate = [
            pin(),
            ToolPin {
                version: 4,
                ..pin()
            },
        ];
        let zero = [ToolPin {
            schema_sha256: [0; 32],
            ..pin()
        }];
        let unversioned = [ToolPin {
            version: 0,
            ..pin()
        }];
        for tools in [duplicate.as_slice(), &zero, &unversioned, &[]] {
            assert!(matches!(
                AgentToolAllowlistPinGuard::new(7, &[registration(tools)]),
                Err(InvalidPolicy)
            ));
        }
        let tools = [pin()];
        let mut store = guard(&tools);
        for version in [0, 2, 4, u64::MAX] {
            let call = Invocation {
                version,
                human_confirmed: true,
                ..SEARCH
            };
            assert_eq!(check(&mut store, live(), call, 99), Err(VersionMismatch));
        }
        let oversized = vec![b'x'; MAX_SCHEMA_BYTES + 1];
        for schema in [
            b"".as_slice(),
            br#"{"type":"string"}"#,
            br#"{"type":"object"} "#,
            &oversized,
        ] {
            let call = Invocation {
                schema,
                human_confirmed: true,
                ..SEARCH
            };
            assert_eq!(check(&mut store, live(), call, 99), Err(SchemaMismatch));
        }
        assert_eq!(check(&mut store, live(), SEARCH, 0), Ok(()));
    }

    #[test]
    fn approval_cannot_substitute_another_tools_pin_or_scope() {
        let schema = br#"{"type":"object","required":["draft_id"]}"#;
        let send = ToolPin {
            name: "mail_send",
            schema_sha256: Sha256::digest(schema).into(),
            ..pin()
        };
        let tools = [pin(), send];
        let mut store = guard(&tools);
        let approved = |schema| Invocation {
            name: send.name,
            schema,
            human_confirmed: true,
            ..SEARCH
        };
        let read = BTreeSet::from(["mail:read".to_owned()]);
        let act = BTreeSet::from(["mail:act".to_owned()]);
        assert_eq!(
            store.check(live(), approved(schema), 10, || Ok(caller(&read))),
            Err(Forbidden)
        );
        assert_eq!(
            store.check(live(), approved(SCHEMA), 10, || Ok(caller(&act))),
            Err(SchemaMismatch)
        );
        assert_eq!(
            store.check(live(), approved(schema), 0, || Ok(caller(&act))),
            Ok(())
        );
    }

    #[test]
    fn confirmation_is_per_invocation_and_never_weakens_catalog_risk() {
        for name in [
            "mail_send",
            "mail_trash",
            "drive_delete",
            "drive_share",
            "chat_post_message",
            "calendar_propose_mutate",
        ] {
            let tools = [ToolPin { name, ..pin() }];
            let mut store = guard(&tools);
            let call = || Invocation { name, ..SEARCH };
            assert_eq!(
                check(&mut store, live(), call(), 0),
                Err(ConfirmationRequired)
            );
            let confirmed = Invocation {
                human_confirmed: true,
                ..call()
            };
            assert_eq!(check(&mut store, live(), confirmed, 0), Ok(()));
            assert_eq!(
                check(&mut store, live(), call(), 0),
                Err(ConfirmationRequired)
            );
        }
        for (destructive, external_egress) in [(true, false), (false, true), (true, true)] {
            let tools = [ToolPin {
                destructive,
                external_egress,
                ..pin()
            }];
            let mut store = guard(&tools);
            assert_eq!(
                check(&mut store, live(), SEARCH, 0),
                Err(ConfirmationRequired)
            );
            let confirmed = Invocation {
                human_confirmed: true,
                ..SEARCH
            };
            assert_eq!(check(&mut store, live(), confirmed, 0), Ok(()));
        }
    }

    #[test]
    fn invalid_policy_and_clock_never_advance_time_or_consume_budget() {
        let tools = [
            pin(),
            ToolPin {
                name: "mail_get_thread",
                ..pin()
            },
        ];
        let mut store = guard(&tools);
        let reg = registration(&tools);
        for ceiling in [
            Policy {
                max_tools: 0,
                ..LIMITS
            },
            Policy {
                max_tools: 1,
                ..LIMITS
            },
            Policy {
                max_tools: MAX_TOOLS + 1,
                ..LIMITS
            },
            Policy {
                max_invocations_per_turn: 0,
                ..LIMITS
            },
            Policy {
                max_invocations_per_turn: MAX_INVOCATIONS_PER_TURN + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                AgentToolAllowlistPinGuard::new(7, &[Registration { ceiling, ..reg }]),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                max_tools: 0,
                ..LIMITS
            },
            Policy {
                max_tools: 1,
                ..LIMITS
            },
            Policy {
                max_tools: 3,
                ..LIMITS
            },
            Policy {
                max_tools: usize::MAX,
                ..LIMITS
            },
            Policy {
                max_invocations_per_turn: 0,
                ..LIMITS
            },
            Policy {
                max_invocations_per_turn: 3,
                ..LIMITS
            },
            Policy {
                max_invocations_per_turn: usize::MAX,
                ..LIMITS
            },
        ] {
            let invalid = Live {
                policy,
                turn_id: 2,
                ..live()
            };
            assert_eq!(
                check(&mut store, invalid, SEARCH, i64::MAX - 1),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(check(&mut store, live(), SEARCH, now), Err(InvalidTime));
        }
        assert_eq!(check(&mut store, live(), SEARCH, 1), Ok(()));
        assert_eq!(check(&mut store, live(), SEARCH, 0), Err(InvalidTime));
        assert_eq!(check(&mut store, live(), SEARCH, 1), Ok(()));
    }

    #[test]
    fn shared_turn_budget_survives_retries_tightening_and_rollback() {
        let tools = [
            pin(),
            ToolPin {
                name: "mail_get_thread",
                ..pin()
            },
        ];
        let mut store = guard(&tools);
        let tight = Live {
            policy: Policy {
                max_invocations_per_turn: 1,
                ..LIMITS
            },
            ..live()
        };
        let zero = Live {
            turn_id: 0,
            ..live()
        };
        assert_eq!(check(&mut store, zero, SEARCH, 1), Err(InvalidTurn));
        assert_eq!(check(&mut store, live(), SEARCH, 1), Ok(()));
        assert_eq!(check(&mut store, tight, SEARCH, 1), Err(TurnLimit));
        let thread = Invocation {
            name: "mail_get_thread",
            ..SEARCH
        };
        assert_eq!(check(&mut store, live(), thread, 1), Ok(()));
        assert_eq!(check(&mut store, live(), SEARCH, 1), Err(TurnLimit));
        let next = Live {
            turn_id: 2,
            ..tight
        };
        assert_eq!(check(&mut store, next, SEARCH, 0), Err(InvalidTime));
        assert_eq!(check(&mut store, live(), SEARCH, 1), Err(TurnLimit));
        assert_eq!(check(&mut store, next, SEARCH, 2), Ok(()));
        assert_eq!(check(&mut store, live(), SEARCH, 2), Err(InvalidTurn));
        assert_eq!(check(&mut store, next, SEARCH, 2), Err(TurnLimit));
        store.slots.first_mut().unwrap().invocations = usize::MAX;
        assert_eq!(check(&mut store, next, SEARCH, 2), Err(TurnLimit));
        assert_eq!(store.slots.first().unwrap().invocations, usize::MAX);
    }

    #[test]
    fn same_agent_cannot_exhaust_or_revoke_another_users_slot() {
        let tools = [pin()];
        let reg = registration(&tools);
        let other = Binding {
            user_id: ActorId::new(42).unwrap(),
            ..key()
        };
        let mut store = AgentToolAllowlistPinGuard::new(
            7,
            &[
                reg,
                Registration {
                    binding: other,
                    ..reg
                },
            ],
        )
        .unwrap();
        for _ in 0..LIMITS.max_invocations_per_turn {
            assert_eq!(check(&mut store, live(), SEARCH, 10), Ok(()));
        }
        assert_eq!(check(&mut store, live(), SEARCH, 10), Err(TurnLimit));
        assert_eq!(
            store.observe(Live {
                kill_switch: true,
                ..live()
            }),
            Err(KillSwitch)
        );
        let second = Live {
            binding: other,
            ..live()
        };
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        let actor = Caller {
            user_id: other.user_id,
            agent: other,
            ..caller(&scopes)
        };
        assert_eq!(store.check(second, SEARCH, 0, || Ok(actor)), Ok(()));
        assert_eq!(store.observe(live()), Err(KillSwitch));
    }
}
