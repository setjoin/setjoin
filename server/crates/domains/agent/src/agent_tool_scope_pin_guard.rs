//! Additional admission for scoped MCP tools. Serialize registration, live
//! observations and dispatch through one tenant guard. Use trusted session and
//! grant records, never identities, policy or scope requirements from arguments.
//! State is process-local. Restore fences and budgets or retire outstanding
//! sessions on state loss. No runtime wiring, ACL or human approval replacement.
#![forbid(unsafe_code)]

use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::AgentPrincipal;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub const MAX_TENANT_SESSIONS: usize = 256;
pub const MAX_CALLS_PER_WINDOW: usize = 120;
pub const MAX_WINDOW_MS: i64 = 86_400_000;
pub const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_AGENT_BYTES: usize = 512;
const MAX_TOOL_BYTES: usize = 64;
const MAX_SCOPE_BYTES: usize = 32;

/// Session IDs are non-reusable server keys, independent of bearer credentials.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub agent_id: &'a str,
    pub session_id: u64,
    pub generation: Generation,
}

impl Binding<'_> {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.session_id == 0
            || self.generation == Generation(0)
            || !(1..=MAX_AGENT_BYTES).contains(&self.agent_id.len())
            || !self
                .agent_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*')
        {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub window_ms: i64,
    pub max_calls: usize,
    pub max_argument_bytes: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_WINDOW_MS).contains(&self.window_ms)
            || !(1..=MAX_CALLS_PER_WINDOW).contains(&self.max_calls)
            || !(1..=MAX_ARGUMENT_BYTES).contains(&self.max_argument_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted issuance snapshot. The grant can narrow the original consent request.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding<'a>,
    pub owner: ActorId,
    pub grant_id: &'a str,
    pub requested_scopes: &'a [&'a str],
    pub granted_scopes: &'a [&'a str],
    pub policy: Policy,
}

/// Fresh authority for exactly one session. Live limits may tighten within
/// the original rolling window. Changing its duration requires a new session.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub killed: bool,
    pub revoked: bool,
    pub eligible: bool,
    pub policy: Policy,
}

/// Supply the authenticated connection's session, resolved target tenant,
/// full server-selected requirements and exact encoded argument bytes.
#[derive(Clone, Copy)]
pub struct Invocation<'a> {
    pub session_id: u64,
    pub target_tenant_id: i64,
    pub tool: &'a str,
    pub required_scopes: &'a [&'a str],
    pub arguments: &'a [u8],
}

/// Internal codes only. Return a uniform refusal across the trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTool,
    ArgumentsTooLarge,
    RateLimit,
    Capacity,
    Killed,
    Revoked,
}

fn supported(scope: &str) -> bool {
    scope.len() <= MAX_SCOPE_BYTES && !scope.contains('*') && ALL_SUPPORTED_SCOPES.contains(&scope)
}

fn valid_scopes(scopes: &[&str]) -> bool {
    (1..=ALL_SUPPORTED_SCOPES.len()).contains(&scopes.len())
        && scopes.iter().enumerate().all(|(index, scope)| {
            supported(scope) && !scopes.iter().take(index).any(|prior| prior == scope)
        })
}

fn subset(scopes: &[&str], ceiling: &[&str]) -> bool {
    if scopes.len() > ceiling.len() {
        return false;
    }
    scopes.iter().all(|s| ceiling.contains(s))
}

// Exact scoped names only. This also excludes controls, invisible characters,
// whitespace and lookalikes. As in the allowlist guard, require act for mixed
// calendar mutations when the arguments have not been classified here.
fn minimum_scope(tool: &str) -> Result<&'static str, Denial> {
    if tool.len() > MAX_TOOL_BYTES {
        return Err(Denial::InvalidTool);
    }
    Ok(match tool {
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
    })
}

struct Caller<'a> {
    tenant: Option<i64>,
    owner: ActorId,
    agent_id: &'a str,
    grant_id: &'a str,
    generation: Generation,
    scopes: &'a BTreeSet<String>,
}

struct Session<'a> {
    grant: Grant<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    expirations: VecDeque<i64>,
}

pub struct AgentToolScopePinGuard<'a> {
    tenant_id: i64,
    sessions: HashMap<u64, Session<'a>>,
}

impl<'a> AgentToolScopePinGuard<'a> {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongBinding);
        }
        Ok(Self {
            tenant_id,
            sessions: HashMap::new(),
        })
    }

    /// A session occupies its slot even after termination. Re-registration
    /// cannot clear a latch, widen a grant or reset its budget.
    pub fn register(&mut self, grant: Grant<'a>) -> Result<(), Denial> {
        grant.binding.validate(self.tenant_id)?;
        if grant.grant_id.len() != 36
            || parse_nonzero_uuid(grant.grant_id).as_deref() != Some(grant.grant_id)
        {
            return Err(Denial::WrongBinding);
        }
        grant.policy.validate()?;
        if !valid_scopes(grant.requested_scopes)
            || !valid_scopes(grant.granted_scopes)
            || !subset(grant.granted_scopes, grant.requested_scopes)
        {
            return Err(Denial::Forbidden);
        }
        let id = grant.binding.session_id;
        if self.sessions.contains_key(&id) {
            return Err(Denial::WrongBinding);
        }
        if self.sessions.len() >= MAX_TENANT_SESSIONS {
            return Err(Denial::Capacity);
        }
        let mut expirations = VecDeque::new();
        expirations
            .try_reserve_exact(grant.policy.max_calls)
            .map_err(|_| Denial::Capacity)?;
        self.sessions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.sessions.insert(
            id,
            Session {
                grant,
                terminal: None,
                last_now: 0,
                expirations,
            },
        );
        Ok(())
    }

    /// Deliver trusted terminal evidence even when no principal can be minted.
    /// Observation needs no clock or allocation and grants no dispatch authority.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_session(live).map(|_| ())
    }

    // Only the pinned binding and its latch are inspected before authorization.
    fn observe_session(&mut self, live: Live<'_>) -> Result<&mut Session<'a>, Denial> {
        live.binding.validate(self.tenant_id)?;
        let session = self
            .sessions
            .get_mut(&live.binding.session_id)
            .filter(|s| s.grant.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        if live.killed {
            session.terminal = Some(Denial::Killed);
        } else if live.revoked {
            session.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = session.terminal {
            return Err(reason);
        }
        Ok(session)
    }

    /// Charge once immediately before dispatch. A failed dispatch has no refund.
    /// Use a fresh PolicyGate principal and nondecreasing milliseconds.
    pub fn authorize(
        &mut self,
        live: Live<'_>,
        agent: &AgentPrincipal,
        call: Invocation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let caller = Caller {
            tenant: agent.domain_id(),
            owner: agent.user(),
            agent_id: agent.client_id(),
            grant_id: agent.grant_id(),
            generation: agent.generation(),
            scopes: agent.scopes(),
        };
        self.check(live, caller, call, now)
    }

    fn check(
        &mut self,
        live: Live<'_>,
        caller: Caller<'_>,
        call: Invocation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let session = self.observe_session(live)?;
        let grant = session.grant;
        let key = grant.binding;
        if !live.eligible
            || caller.tenant != Some(key.tenant_id)
            || call.target_tenant_id != key.tenant_id
            || call.session_id != key.session_id
            || caller.owner != grant.owner
            || caller.agent_id != key.agent_id
            || caller.grant_id != grant.grant_id
            || caller.generation != key.generation
        {
            return Err(Denial::Forbidden);
        }
        let policy = live.policy;
        policy.validate()?;
        if policy.window_ms != grant.policy.window_ms
            || policy.max_calls > grant.policy.max_calls
            || policy.max_argument_bytes > grant.policy.max_argument_bytes
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < session.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now
            .checked_add(policy.window_ms)
            .ok_or(Denial::InvalidTime)?;
        if call.arguments.len() > policy.max_argument_bytes {
            return Err(Denial::ArgumentsTooLarge);
        }
        let minimum = minimum_scope(call.tool)?;
        let required = call.required_scopes;
        if !valid_scopes(required)
            || !required.contains(&minimum)
            || !subset(required, grant.granted_scopes)
            || caller.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || !caller.scopes.iter().all(|s| supported(s))
            || !required.iter().all(|s| caller.scopes.contains(*s))
        {
            return Err(Denial::Forbidden);
        }

        // Ordered expirations implement (now - window, now]. All storage was
        // reserved at registration, including space for a call at the limit.
        session.last_now = now;
        while session.expirations.front().is_some_and(|&end| end <= now) {
            session.expirations.pop_front();
        }
        if session.expirations.len() >= policy.max_calls {
            return Err(Denial::RateLimit);
        }
        session.expirations.push_back(expires);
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
        session_id: 1,
        generation: Generation(3),
    };
    const LIMITS: Policy = Policy {
        window_ms: 10,
        max_calls: 2,
        max_argument_bytes: 4,
    };
    const LIVE: Live<'static> = Live {
        binding: KEY,
        killed: false,
        revoked: false,
        eligible: true,
        policy: LIMITS,
    };
    const READ: &[&str] = &["mail:read"];
    const BOTH: &[&str] = &["mail:read", "drive:read"];
    const CALL: Invocation<'static> = Invocation {
        session_id: KEY.session_id,
        target_tenant_id: KEY.tenant_id,
        tool: "mail_search",
        required_scopes: READ,
        arguments: b"{}",
    };

    fn grant() -> Grant<'static> {
        Grant {
            binding: KEY,
            owner: ActorId::new(4).unwrap(),
            grant_id: "00000000-0000-4000-8000-000000000001",
            requested_scopes: BOTH,
            granted_scopes: BOTH,
            policy: LIMITS,
        }
    }

    fn guard() -> AgentToolScopePinGuard<'static> {
        let mut guard = AgentToolScopePinGuard::new(KEY.tenant_id).unwrap();
        guard.register(grant()).unwrap();
        guard
    }

    fn caller(scopes: &BTreeSet<String>) -> Caller<'_> {
        Caller {
            tenant: Some(KEY.tenant_id),
            owner: grant().owner,
            agent_id: KEY.agent_id,
            grant_id: grant().grant_id,
            generation: KEY.generation,
            scopes,
        }
    }

    fn check(
        guard: &mut AgentToolScopePinGuard<'_>,
        live: Live<'_>,
        call: Invocation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let scopes = BOTH.iter().map(|s| s.to_string()).collect();
        guard.check(live, caller(&scopes), call, now)
    }

    #[test]
    fn invalid_pins_never_claim_a_slot() {
        let mut store = AgentToolScopePinGuard::new(KEY.tenant_id).unwrap();
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                session_id: 0,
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
                agent_id: "agent*",
                ..KEY
            },
            Binding {
                agent_id: "agent\u{c}",
                ..KEY
            },
        ] {
            let pin = Grant { binding, ..grant() };
            assert_eq!(store.register(pin), Err(WrongBinding));
        }
        for grant_id in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-4000-8000-00000000000A",
        ] {
            let pin = Grant {
                grant_id,
                ..grant()
            };
            assert_eq!(store.register(pin), Err(WrongBinding));
        }
        assert!(store.sessions.is_empty());
        assert_eq!(store.register(grant()), Ok(()));
    }

    #[test]
    fn grant_may_equal_or_narrow_consent_but_never_expand_it() {
        let mut store = AgentToolScopePinGuard::new(KEY.tenant_id).unwrap();
        for (requested_scopes, granted_scopes) in [
            (READ, BOTH),
            (BOTH, &["mail:read", "chat:read"][..]),
            (BOTH, &[]),
            (&["*"], READ),
            (&["mail:read", "mail:*"], READ),
            (&["mail:read", "mail:read"], READ),
            (BOTH, &["mail:*"]),
            (BOTH, &["mail:read", "mail:read"]),
            (BOTH, &["users.impersonate"]),
        ] {
            assert_eq!(
                store.register(Grant {
                    requested_scopes,
                    granted_scopes,
                    ..grant()
                }),
                Err(Forbidden)
            );
        }
        store
            .register(Grant {
                granted_scopes: READ,
                ..grant()
            })
            .unwrap();
        assert_eq!(
            check(
                &mut store,
                LIVE,
                Invocation {
                    required_scopes: BOTH,
                    ..CALL
                },
                0
            ),
            Err(Forbidden)
        );
        assert_eq!(check(&mut store, LIVE, CALL, 0), Ok(()));
        assert_eq!(
            check(
                &mut guard(),
                LIVE,
                Invocation {
                    required_scopes: &["drive:read", "mail:read"],
                    ..CALL
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn every_requirement_must_be_exact_and_current() {
        let mut store = guard();
        let excessive = ["mail:read"; 64];
        for required_scopes in [
            &[][..],
            &["*"],
            &["mail:*"],
            &["mail:read", "*"],
            &["mail:read", "chat:read"],
            &["mail:read", "mail:read"],
            &["mail:read_extra"],
            &["Mail:read"],
            &["drive:read"],
            &excessive,
        ] {
            assert_eq!(
                check(
                    &mut store,
                    LIVE,
                    Invocation {
                        required_scopes,
                        ..CALL
                    },
                    90
                ),
                Err(Forbidden)
            );
        }
        for tool in ["mail_send", "mail_upsert_draft", "drive_search"] {
            assert_eq!(
                check(&mut store, LIVE, Invocation { tool, ..CALL }, 90),
                Err(Forbidden)
            );
        }
        for names in [
            READ,
            &["mail:read", "drive:*"],
            &["drive:read", "mail:read", "*"],
        ] {
            let scopes = names.iter().map(|s| s.to_string()).collect();
            let call = Invocation {
                required_scopes: BOTH,
                ..CALL
            };
            assert_eq!(store.check(LIVE, caller(&scopes), call, 90), Err(Forbidden));
        }
        assert_eq!(check(&mut store, LIVE, CALL, 0), Ok(()));
    }

    #[test]
    fn tool_names_are_exact_without_normalization() {
        let mut store = guard();
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let tool = format!("mail_{ch}search");
            assert_eq!(
                check(
                    &mut store,
                    LIVE,
                    Invocation {
                        tool: &tool,
                        ..CALL
                    },
                    1
                ),
                Err(InvalidTool)
            );
        }
        for tool in [
            "",
            "*",
            "mail_*",
            "mail_search ",
            "Mail_search",
            "unknown",
            &"a".repeat(MAX_TOOL_BYTES + 1),
        ] {
            assert_eq!(
                check(&mut store, LIVE, Invocation { tool, ..CALL }, 1),
                Err(InvalidTool)
            );
        }
        assert_eq!(check(&mut store, LIVE, CALL, 0), Ok(()));
    }

    #[test]
    fn session_requires_an_eligible_owner_and_exact_sealed_identity() {
        let mut store = guard();
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        for actor in [
            Caller {
                tenant: None,
                ..caller(&scopes)
            },
            Caller {
                tenant: Some(8),
                ..caller(&scopes)
            },
            Caller {
                owner: ActorId::new(5).unwrap(),
                ..caller(&scopes)
            },
            Caller {
                agent_id: "other",
                ..caller(&scopes)
            },
            Caller {
                grant_id: "00000000-0000-4000-8000-000000000002",
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(0),
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(4),
                ..caller(&scopes)
            },
        ] {
            assert_eq!(store.check(LIVE, actor, CALL, 20), Err(Forbidden));
        }
        for call in [
            Invocation {
                target_tenant_id: 8,
                ..CALL
            },
            Invocation {
                session_id: 2,
                ..CALL
            },
        ] {
            assert_eq!(check(&mut store, LIVE, call, 20), Err(Forbidden));
        }
        assert_eq!(
            check(
                &mut store,
                Live {
                    eligible: false,
                    ..LIVE
                },
                CALL,
                20
            ),
            Err(Forbidden)
        );
        assert_eq!(check(&mut store, LIVE, CALL, 0), Ok(()));
    }

    #[test]
    fn matching_fences_precede_invalid_caller_policy_clock_and_input() {
        for (killed, revoked, reason) in [
            (true, false, Killed),
            (false, true, Revoked),
            (true, true, Killed),
        ] {
            let mut store = guard();
            let live = Live {
                killed,
                revoked,
                eligible: false,
                policy: Policy {
                    max_calls: 0,
                    ..LIMITS
                },
                ..LIVE
            };
            let scopes = BTreeSet::new();
            let actor = Caller {
                tenant: None,
                ..caller(&scopes)
            };
            let call = Invocation {
                tool: "*",
                session_id: 0,
                ..CALL
            };
            assert_eq!(store.check(live, actor, call, -1), Err(reason));
            assert_eq!(store.observe(LIVE), Err(reason));
            assert_eq!(
                check(
                    &mut store,
                    Live {
                        eligible: false,
                        ..LIVE
                    },
                    CALL,
                    i64::MAX
                ),
                Err(reason)
            );
            assert_eq!(check(&mut store, LIVE, CALL, 0), Err(reason));
            assert_eq!(store.register(grant()), Err(WrongBinding));
        }
    }

    #[test]
    fn binding_precedes_latch_reads_and_writes() {
        assert!(matches!(AgentToolScopePinGuard::new(0), Err(WrongBinding)));
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                agent_id: "other",
                ..KEY
            },
            Binding {
                agent_id: "*",
                ..KEY
            },
            Binding {
                session_id: 0,
                ..KEY
            },
            Binding {
                session_id: 2,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(2),
                ..KEY
            },
        ] {
            let mut store = guard();
            let foreign = Live {
                binding,
                killed: true,
                ..LIVE
            };
            assert_eq!(store.observe(foreign), Err(WrongBinding));
            assert_eq!(check(&mut store, LIVE, CALL, 1), Ok(()));
            assert_eq!(
                store.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(check(&mut store, foreign, CALL, -1), Err(WrongBinding));
            assert_eq!(store.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn rejected_policy_never_advances_time_or_discards_charges() {
        let mut store = guard();
        assert_eq!(check(&mut store, LIVE, CALL, 1), Ok(()));
        for policy in [
            Policy {
                max_calls: 0,
                ..LIMITS
            },
            Policy {
                max_calls: MAX_CALLS_PER_WINDOW + 1,
                ..LIMITS
            },
            Policy {
                max_argument_bytes: 0,
                ..LIMITS
            },
            Policy {
                max_argument_bytes: MAX_ARGUMENT_BYTES + 1,
                ..LIMITS
            },
            Policy {
                window_ms: 0,
                ..LIMITS
            },
            Policy {
                window_ms: MAX_WINDOW_MS + 1,
                ..LIMITS
            },
        ] {
            let mut empty = AgentToolScopePinGuard::new(KEY.tenant_id).unwrap();
            assert_eq!(
                empty.register(Grant { policy, ..grant() }),
                Err(InvalidPolicy)
            );
            assert_eq!(
                check(&mut store, Live { policy, ..LIVE }, CALL, 50),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_calls: 3,
                ..LIMITS
            },
            Policy {
                max_argument_bytes: 5,
                ..LIMITS
            },
            Policy {
                window_ms: 9,
                ..LIMITS
            },
            Policy {
                window_ms: 11,
                ..LIMITS
            },
        ] {
            assert_eq!(
                check(&mut store, Live { policy, ..LIVE }, CALL, 50),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut store, LIVE, CALL, 2), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 2), Err(RateLimit));
    }

    #[test]
    fn exact_policy_ceilings_allow_the_last_slot_and_reuse_expired_storage() {
        let policy = Policy {
            window_ms: MAX_WINDOW_MS,
            max_calls: MAX_CALLS_PER_WINDOW,
            max_argument_bytes: MAX_ARGUMENT_BYTES,
        };
        let live = Live { policy, ..LIVE };
        let mut store = AgentToolScopePinGuard::new(KEY.tenant_id).unwrap();
        store.register(Grant { policy, ..grant() }).unwrap();
        let bytes = vec![0; MAX_ARGUMENT_BYTES];
        let call = Invocation {
            arguments: &bytes,
            ..CALL
        };
        for _ in 0..MAX_CALLS_PER_WINDOW {
            assert_eq!(check(&mut store, live, call, 0), Ok(()));
        }
        assert_eq!(check(&mut store, live, call, 0), Err(RateLimit));
        assert_eq!(check(&mut store, live, call, MAX_WINDOW_MS), Ok(()));
    }

    #[test]
    fn charge_uses_raw_bytes_and_shared_rolling_window() {
        let mut store = guard();
        let exact = Invocation {
            arguments: "éé".as_bytes(),
            ..CALL
        };
        let over = Invocation {
            arguments: "éé!".as_bytes(),
            ..CALL
        };
        assert_eq!(check(&mut store, LIVE, over, 40), Err(ArgumentsTooLarge));
        let tight = Live {
            policy: Policy {
                max_argument_bytes: 3,
                max_calls: 1,
                ..LIMITS
            },
            ..LIVE
        };
        assert_eq!(check(&mut store, tight, exact, 40), Err(ArgumentsTooLarge));
        assert_eq!(check(&mut store, LIVE, exact, 0), Ok(()));
        assert_eq!(check(&mut store, tight, CALL, 1), Err(RateLimit));
        let other = Invocation {
            tool: "mail_get_thread",
            ..CALL
        };
        assert_eq!(check(&mut store, LIVE, other, 4), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 9), Err(RateLimit));
        assert_eq!(check(&mut store, LIVE, CALL, 8), Err(InvalidTime));
        assert_eq!(check(&mut store, LIVE, CALL, 10), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 13), Err(RateLimit));
        assert_eq!(check(&mut store, LIVE, CALL, 14), Ok(()));
    }

    #[test]
    fn negative_rollback_and_overflow_do_not_spend_or_move_the_clock() {
        let mut store = guard();
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(check(&mut store, LIVE, CALL, now), Err(InvalidTime));
        }
        assert_eq!(check(&mut store, LIVE, CALL, 1), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 0), Err(InvalidTime));
        assert_eq!(
            check(&mut store, LIVE, CALL, i64::MAX - LIMITS.window_ms),
            Ok(())
        );
    }

    #[test]
    fn full_tenant_retains_independent_session_budgets_and_latches() {
        let mut store = guard();
        let limit = u64::try_from(MAX_TENANT_SESSIONS).unwrap();
        for session_id in 2..=limit {
            store
                .register(Grant {
                    binding: Binding { session_id, ..KEY },
                    ..grant()
                })
                .unwrap();
        }
        assert_eq!(
            store.register(Grant {
                binding: Binding {
                    session_id: limit + 1,
                    ..KEY
                },
                ..grant()
            }),
            Err(Capacity)
        );
        assert_eq!(check(&mut store, LIVE, CALL, 9), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 9), Ok(()));
        assert_eq!(check(&mut store, LIVE, CALL, 9), Err(RateLimit));
        assert_eq!(
            store.observe(Live {
                killed: true,
                ..LIVE
            }),
            Err(Killed)
        );
        assert_eq!(check(&mut store, LIVE, CALL, 10), Err(Killed));
        let live = Live {
            binding: Binding {
                session_id: 2,
                ..KEY
            },
            ..LIVE
        };
        assert_eq!(
            check(
                &mut store,
                live,
                Invocation {
                    session_id: 2,
                    ..CALL
                },
                0
            ),
            Ok(())
        );
    }
}
