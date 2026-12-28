//! Connected agents (#1008, #1013, Stage B). Serialize trusted observations and
//! dispatch through one fixed roster per tenant. Restore only current sessions
//! after state loss. Never accept bindings, authority or action classes from tools.
//! Domain ACLs, durable single-use approvals and destination checks still apply.
//! No route, transport or worker is installed here.
#![forbid(unsafe_code)]

use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::{AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, Generation, OperationId};
use std::collections::BTreeSet;
use std::fmt;

pub const MAX_TENANT_SESSIONS: usize = 256;

/// Non-reusable server session key and the exact delegation at issuance.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub generation: Generation,
    pub client_id: &'a str,
    pub grant_id: &'a str,
    pub session_id: u64,
}

impl fmt::Debug for Binding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl Binding<'_> {
    fn valid(self) -> bool {
        self.tenant_id > 0
            && self.generation != Generation(0)
            && self.session_id != 0
            && (1..=512).contains(&self.client_id.len())
            && self
                .client_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*')
            && self.grant_id.len() == 36
            && parse_nonzero_uuid(self.grant_id).as_deref() == Some(self.grant_id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Read,
    Mutate,
    ExternalEgress,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Grants {
    pub read: bool,
    pub mutate: bool,
    pub external_egress: bool,
}

impl Grants {
    fn permits(self, action: Action) -> bool {
        match action {
            Action::Read => self.read,
            Action::Mutate => self.mutate,
            Action::ExternalEgress => self.external_egress,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Session<'a> {
    pub binding: Binding<'a>,
    pub grants: Grants,
}

/// Active requires fresh eligibility, expiry and policy checks. Supply stops
/// independently of principal minting, even when a request is malformed.
#[derive(Clone, Copy)]
pub enum Live<'a> {
    Active {
        binding: Binding<'a>,
        owner_generation: Generation,
        grants: Grants,
    },
    SessionRevoked(Binding<'a>),
    GenerationRevoked {
        tenant_id: i64,
        owner: ActorId,
        generation: Generation,
    },
    Unavailable,
}

/// Resolve the session from the connection and the target from the resource.
/// The digest covers the exact tool, target, destination and canonical arguments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub target_tenant_id: i64,
    pub target_owner: ActorId,
    pub action: Action,
    pub required_scope: &'a str,
    pub operation_id: OperationId,
    pub payload_digest: Digest,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl Request<'_> {
    fn requires_approval(self) -> Result<bool, Denial> {
        if self.target_tenant_id != self.binding.tenant_id
            || self.target_owner != self.binding.owner
        {
            return Err(Denial::WrongBinding);
        }
        if self.operation_id == OperationId([0; 16])
            || self.payload_digest == Digest([0; 32])
            || !ALL_SUPPORTED_SCOPES.contains(&self.required_scope)
        {
            return Err(Denial::Forbidden);
        }
        match (self.action, self.required_scope.split_once(':')) {
            (Action::Read, Some((_, "read"))) | (Action::Mutate, Some((_, "write_local"))) => {
                Ok(false)
            }
            (Action::Mutate | Action::ExternalEgress, Some((_, "act"))) => Ok(true),
            _ => Err(Denial::Forbidden),
        }
    }
}

/// Move-only evidence. Mint only from the immutable snapshot after the human
/// HTTP approval transaction has claimed this operation exactly once.
#[derive(Debug)]
pub struct HumanApproval<'a>(Request<'a>);

struct Approver {
    tenant_id: Option<i64>,
    user: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent_backed: bool,
}

impl<'a> HumanApproval<'a> {
    pub fn from_claim(user: &UserPrincipal, approved: Request<'a>) -> Result<Self, Denial> {
        Self::verify(
            Approver {
                tenant_id: user.domain_id(),
                user: user.user(),
                generation: user.generation(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent_backed: user.agent_grant_id().is_some(),
            },
            approved,
        )
    }

    fn verify(user: Approver, approved: Request<'a>) -> Result<Self, Denial> {
        let key = approved.binding;
        if !key.valid()
            || user.tenant_id != Some(key.tenant_id)
            || user.user != key.owner
            || user.generation != key.generation
            || user.guest
            || user.impersonated
            || user.agent_backed
            || !approved.requires_approval()?
        {
            return Err(Denial::ApprovalRequired);
        }
        Ok(Self(approved))
    }
}

// Only the sealed PolicyGate principal supplies these facts in production.
#[derive(Clone, Copy)]
struct Caller<'a> {
    tenant_id: Option<i64>,
    owner: ActorId,
    generation: Generation,
    client_id: &'a str,
    grant_id: &'a str,
    scopes: &'a BTreeSet<String>,
}

/// Internal classifications only. Return a uniform denial to the agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Forbidden,
    Revoked,
    ApprovalRequired,
    Capacity,
}

pub struct AgentConnectedAccessGuard<'a> {
    tenant_id: i64,
    sessions: Vec<Session<'a>>,
}

impl<'a> AgentConnectedAccessGuard<'a> {
    /// Pin one generation per owner. Multiple connections may share a grant
    /// but cannot rebind it to a different owner or client.
    pub fn new(tenant_id: i64, roster: &[Session<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_SESSIONS {
            return Err(Denial::Capacity);
        }
        let mut sessions = Vec::new();
        sessions
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for (i, session) in roster.iter().enumerate() {
            let key = session.binding;
            if key.tenant_id != tenant_id
                || !key.valid()
                || roster[..i].iter().any(|prior| {
                    let other = prior.binding;
                    other.session_id == key.session_id
                        || (other.owner == key.owner && other.generation != key.generation)
                        || (other.grant_id == key.grant_id
                            && (other.owner != key.owner || other.client_id != key.client_id))
                })
            {
                return Err(Denial::WrongBinding);
            }
            if session.grants == Grants::default() {
                return Err(Denial::Forbidden);
            }
            sessions.push(*session);
        }
        Ok(Self {
            tenant_id,
            sessions,
        })
    }

    /// Apply trusted events even between requests. A matching stop returns
    /// Revoked after removal. No observation can add a session back.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.resolve(live).map(|_| ())
    }

    fn evict_generation(
        &mut self,
        tenant_id: i64,
        owner: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if tenant_id != self.tenant_id || generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        let before = self.sessions.len();
        self.sessions
            .retain(|s| s.binding.owner != owner || s.binding.generation != generation);
        if self.sessions.len() == before {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn resolve(&mut self, live: Live<'_>) -> Result<(Session<'a>, Grants), Denial> {
        match live {
            Live::Unavailable => Err(Denial::Forbidden),
            Live::SessionRevoked(binding) => {
                let index = self
                    .sessions
                    .iter()
                    .position(|s| s.binding == binding)
                    .ok_or(Denial::WrongBinding)?;
                self.sessions.swap_remove(index);
                Err(Denial::Revoked)
            }
            Live::GenerationRevoked {
                tenant_id,
                owner,
                generation,
            } => {
                self.evict_generation(tenant_id, owner, generation)?;
                Err(Denial::Revoked)
            }
            Live::Active {
                binding,
                owner_generation,
                grants,
            } => {
                let session = self
                    .sessions
                    .iter()
                    .find(|s| s.binding == binding)
                    .copied()
                    .ok_or(Denial::WrongBinding)?;
                if owner_generation > binding.generation {
                    self.evict_generation(binding.tenant_id, binding.owner, binding.generation)?;
                    return Err(Denial::Revoked);
                }
                if owner_generation != binding.generation {
                    return Err(Denial::WrongBinding);
                }
                Ok((session, grants))
            }
        }
    }

    /// Recheck immediately before dispatch under the same serialization as
    /// revocation. Each retry requires new authority and any required approval.
    pub fn authorize(
        &mut self,
        live: Live<'_>,
        agent: &AgentPrincipal,
        request: Request<'_>,
        approval: Option<HumanApproval<'_>>,
    ) -> Result<(), Denial> {
        self.check(
            live,
            Caller {
                tenant_id: agent.domain_id(),
                owner: agent.user(),
                generation: agent.generation(),
                client_id: agent.client_id(),
                grant_id: agent.grant_id(),
                scopes: agent.scopes(),
            },
            request,
            approval,
        )
    }

    fn check(
        &mut self,
        live: Live<'_>,
        caller: Caller<'_>,
        request: Request<'_>,
        approval: Option<HumanApproval<'_>>,
    ) -> Result<(), Denial> {
        let (session, grants) = self.resolve(live)?;
        let key = session.binding;
        if caller.tenant_id != Some(key.tenant_id)
            || caller.owner != key.owner
            || caller.generation != key.generation
            || caller.client_id != key.client_id
            || caller.grant_id != key.grant_id
            || request.binding != key
        {
            return Err(Denial::WrongBinding);
        }
        let needs_approval = request.requires_approval()?;
        if !session.grants.permits(request.action)
            || !grants.permits(request.action)
            || caller.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || !caller
                .scopes
                .iter()
                .all(|s| ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
            || !caller.scopes.contains(request.required_scope)
        {
            return Err(Denial::Forbidden);
        }
        match (needs_approval, approval) {
            (false, None) => Ok(()),
            (true, Some(proof)) if proof.0 == request => Ok(()),
            _ => Err(Denial::ApprovalRequired),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;

    const ALL: Grants = Grants {
        read: true,
        mutate: true,
        external_egress: true,
    };
    const SECOND_GRANT: &str = "00000000-0000-4000-8000-000000000002";

    fn key() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            owner: ActorId::new(11).unwrap(),
            generation: Generation(3),
            client_id: "assistant",
            grant_id: "00000000-0000-4000-8000-000000000001",
            session_id: 1,
        }
    }

    fn other_owner() -> ActorId {
        ActorId::new(12).unwrap()
    }

    fn session(binding: Binding<'_>) -> Session<'_> {
        Session {
            binding,
            grants: ALL,
        }
    }

    fn guard() -> AgentConnectedAccessGuard<'static> {
        AgentConnectedAccessGuard::new(key().tenant_id, &[session(key())]).unwrap()
    }

    fn live(binding: Binding<'_>) -> Live<'_> {
        Live::Active {
            binding,
            owner_generation: binding.generation,
            grants: ALL,
        }
    }

    fn scopes(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn caller(scopes: &BTreeSet<String>) -> Caller<'_> {
        Caller {
            tenant_id: Some(key().tenant_id),
            owner: key().owner,
            generation: key().generation,
            client_id: key().client_id,
            grant_id: key().grant_id,
            scopes,
        }
    }

    fn human() -> Approver {
        Approver {
            tenant_id: Some(key().tenant_id),
            user: key().owner,
            generation: key().generation,
            guest: false,
            impersonated: false,
            agent_backed: false,
        }
    }

    fn request(action: Action) -> Request<'static> {
        Request {
            binding: key(),
            target_tenant_id: key().tenant_id,
            target_owner: key().owner,
            action,
            required_scope: match action {
                Read => "mail:read",
                Mutate => "mail:write_local",
                ExternalEgress => "mail:act",
            },
            operation_id: OperationId([4; 16]),
            payload_digest: Digest([5; 32]),
        }
    }

    fn approved(req: Request<'_>) -> Option<HumanApproval<'_>> {
        Some(HumanApproval::verify(human(), req).unwrap())
    }

    #[test]
    fn each_action_requires_its_own_issued_and_live_grant() {
        let scopes = scopes(ALL_SUPPORTED_SCOPES);
        for issued in 1..8 {
            for current in 0..8 {
                let grants = |bits: u8| Grants {
                    read: bits & 1 != 0,
                    mutate: bits & 2 != 0,
                    external_egress: bits & 4 != 0,
                };
                let roster = [Session {
                    binding: key(),
                    grants: grants(issued),
                }];
                let mut guard = AgentConnectedAccessGuard::new(key().tenant_id, &roster).unwrap();
                let authority = Live::Active {
                    binding: key(),
                    owner_generation: key().generation,
                    grants: grants(current),
                };
                for (action, bit) in [(Read, 1_u8), (Mutate, 2), (ExternalEgress, 4)] {
                    let req = request(action);
                    let proof = if action == ExternalEgress {
                        approved(req)
                    } else {
                        None
                    };
                    let expected = if issued & current & bit != 0 {
                        Ok(())
                    } else {
                        Err(Forbidden)
                    };
                    assert_eq!(
                        guard.check(authority, caller(&scopes), req, proof),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn scopes_cannot_substitute_for_another_domain_or_lower_the_action_class() {
        let mut guard = guard();
        let all = scopes(ALL_SUPPORTED_SCOPES);
        for action in [Read, Mutate, ExternalEgress] {
            let req = request(action);
            for invalid in [
                scopes(&[]),
                scopes(&["drive:read", "drive:write_local", "drive:act"]),
                scopes(&[req.required_scope, "*"]),
                scopes(&[req.required_scope, "admin:act"]),
            ] {
                let proof = if action == ExternalEgress {
                    approved(req)
                } else {
                    None
                };
                assert_eq!(
                    guard.check(live(key()), caller(&invalid), req, proof),
                    Err(Forbidden)
                );
            }
        }
        for (action, required_scope) in [
            (Read, "mail:write_local"),
            (Read, "mail:act"),
            (Mutate, "mail:read"),
            (ExternalEgress, "mail:read"),
            (ExternalEgress, "mail:write_local"),
            (ExternalEgress, "unknown:act"),
            (ExternalEgress, "*:act"),
            (ExternalEgress, ""),
        ] {
            let req = Request {
                required_scope,
                ..request(action)
            };
            assert_eq!(
                guard.check(live(key()), caller(&all), req, None),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn every_egress_and_destructive_mutation_needs_the_exact_claim() {
        let mut guard = guard();
        let scopes = scopes(ALL_SUPPORTED_SCOPES);
        let agent = caller(&scopes);
        let send = request(ExternalEgress);
        let delete = Request {
            action: Mutate,
            ..send
        };
        for req in [send, delete] {
            assert_eq!(
                guard.check(live(key()), agent, req, None),
                Err(ApprovalRequired)
            );
            assert_eq!(guard.check(live(key()), agent, req, approved(req)), Ok(()));
        }
        for changed in [
            delete,
            Request {
                operation_id: OperationId([9; 16]),
                ..send
            },
            Request {
                payload_digest: Digest([9; 32]),
                ..send
            },
            Request {
                required_scope: "chat:act",
                ..send
            },
            Request {
                binding: Binding {
                    session_id: 2,
                    ..key()
                },
                ..send
            },
            Request {
                binding: Binding {
                    grant_id: SECOND_GRANT,
                    ..key()
                },
                ..send
            },
            Request {
                binding: Binding {
                    client_id: "another",
                    ..key()
                },
                ..send
            },
        ] {
            assert_eq!(
                guard.check(live(key()), agent, send, approved(changed)),
                Err(ApprovalRequired)
            );
        }
        assert_eq!(
            guard.check(live(key()), agent, request(Read), approved(send)),
            Err(ApprovalRequired)
        );
    }

    #[test]
    fn a_valid_claim_from_another_tenant_owner_or_generation_cannot_transfer() {
        let mut guard = guard();
        let scopes = scopes(&["mail:act"]);
        let send = request(ExternalEgress);
        for binding in [
            Binding {
                tenant_id: 8,
                ..key()
            },
            Binding {
                owner: other_owner(),
                ..key()
            },
            Binding {
                generation: Generation(2),
                ..key()
            },
        ] {
            let approver = Approver {
                tenant_id: Some(binding.tenant_id),
                user: binding.owner,
                generation: binding.generation,
                ..human()
            };
            let other = Request {
                binding,
                target_tenant_id: binding.tenant_id,
                target_owner: binding.owner,
                ..send
            };
            let proof = HumanApproval::verify(approver, other).unwrap();
            assert_eq!(
                guard.check(live(key()), caller(&scopes), send, Some(proof)),
                Err(ApprovalRequired)
            );
        }
        assert_eq!(
            guard.check(live(key()), caller(&scopes), send, approved(send)),
            Ok(())
        );
    }

    #[test]
    fn only_a_direct_human_owner_at_the_pinned_generation_can_approve() {
        let req = request(ExternalEgress);
        for invalid in [
            Approver {
                tenant_id: None,
                ..human()
            },
            Approver {
                tenant_id: Some(8),
                ..human()
            },
            Approver {
                user: other_owner(),
                ..human()
            },
            Approver {
                generation: Generation(0),
                ..human()
            },
            Approver {
                generation: Generation(2),
                ..human()
            },
            Approver {
                generation: Generation(4),
                ..human()
            },
            Approver {
                guest: true,
                ..human()
            },
            Approver {
                impersonated: true,
                ..human()
            },
            Approver {
                agent_backed: true,
                ..human()
            },
        ] {
            assert_eq!(
                HumanApproval::verify(invalid, req).unwrap_err(),
                ApprovalRequired
            );
        }
        assert!(HumanApproval::verify(human(), request(Read)).is_err());
    }

    #[test]
    fn authenticated_agent_must_match_every_pinned_field() {
        let mut guard = guard();
        let scopes = scopes(&["mail:read"]);
        let agent = caller(&scopes);
        for invalid in [
            Caller {
                tenant_id: None,
                ..agent
            },
            Caller {
                tenant_id: Some(8),
                ..agent
            },
            Caller {
                owner: other_owner(),
                ..agent
            },
            Caller {
                generation: Generation(0),
                ..agent
            },
            Caller {
                generation: Generation(2),
                ..agent
            },
            Caller {
                generation: Generation(4),
                ..agent
            },
            Caller {
                client_id: "Assistant",
                ..agent
            },
            Caller {
                grant_id: SECOND_GRANT,
                ..agent
            },
        ] {
            assert_eq!(
                guard.check(live(key()), invalid, request(Read), None),
                Err(WrongBinding)
            );
        }
        assert_eq!(
            guard.check(Live::Unavailable, agent, request(Read), None),
            Err(Forbidden)
        );
        assert_eq!(guard.check(live(key()), agent, request(Read), None), Ok(()));
    }

    #[test]
    fn invalid_targets_and_empty_operation_evidence_fail_closed() {
        let mut guard = guard();
        let scopes = scopes(ALL_SUPPORTED_SCOPES);
        let req = request(ExternalEgress);
        for invalid in [
            Request {
                target_tenant_id: 0,
                ..req
            },
            Request {
                target_tenant_id: 8,
                ..req
            },
            Request {
                target_owner: other_owner(),
                ..req
            },
            Request {
                operation_id: OperationId([0; 16]),
                ..req
            },
            Request {
                payload_digest: Digest([0; 32]),
                ..req
            },
        ] {
            assert!(HumanApproval::verify(human(), invalid).is_err());
            assert!(guard
                .check(live(key()), caller(&scopes), invalid, approved(req))
                .is_err());
        }
    }

    #[test]
    fn foreign_or_stale_evidence_cannot_use_or_evict_the_session() {
        let mut guard = guard();
        let scopes = scopes(&["mail:read"]);
        for binding in [
            Binding {
                tenant_id: 8,
                ..key()
            },
            Binding {
                owner: other_owner(),
                ..key()
            },
            Binding {
                generation: Generation(2),
                ..key()
            },
            Binding {
                generation: Generation(4),
                ..key()
            },
            Binding {
                client_id: "other",
                ..key()
            },
            Binding {
                grant_id: SECOND_GRANT,
                ..key()
            },
            Binding {
                session_id: 2,
                ..key()
            },
        ] {
            let req = Request {
                binding,
                ..request(Read)
            };
            assert_eq!(
                guard.check(live(key()), caller(&scopes), req, None),
                Err(WrongBinding)
            );
            assert_eq!(guard.observe(live(binding)), Err(WrongBinding));
            assert_eq!(
                guard.observe(Live::SessionRevoked(binding)),
                Err(WrongBinding)
            );
        }
        for (tenant_id, owner, generation) in [
            (8, key().owner, key().generation),
            (7, other_owner(), key().generation),
            (7, key().owner, Generation(0)),
            (7, key().owner, Generation(2)),
            (7, key().owner, Generation(4)),
        ] {
            let event = Live::GenerationRevoked {
                tenant_id,
                owner,
                generation,
            };
            assert_eq!(guard.observe(event), Err(WrongBinding));
        }
        for owner_generation in [Generation(0), Generation(2)] {
            let stale = Live::Active {
                binding: key(),
                owner_generation,
                grants: ALL,
            };
            assert_eq!(guard.observe(stale), Err(WrongBinding));
        }
        assert_eq!(
            guard.check(live(key()), caller(&scopes), request(Read), None),
            Ok(())
        );
    }

    #[test]
    fn session_revocation_precedes_bad_requests_and_cannot_be_undone() {
        let sibling = Binding {
            session_id: 2,
            ..key()
        };
        let roster = [session(key()), session(sibling)];
        let mut guard = AgentConnectedAccessGuard::new(7, &roster).unwrap();
        let scopes = scopes(ALL_SUPPORTED_SCOPES);
        let agent = caller(&scopes);
        let send = request(ExternalEgress);
        let pending = approved(send);
        let invalid = Request {
            target_tenant_id: 8,
            ..send
        };
        assert_eq!(
            guard.check(Live::SessionRevoked(key()), agent, invalid, None),
            Err(Revoked)
        );
        assert_eq!(guard.sessions.len(), 1);
        assert_eq!(
            guard.check(live(key()), agent, send, pending),
            Err(WrongBinding)
        );
        assert_eq!(
            guard.observe(Live::SessionRevoked(key())),
            Err(WrongBinding)
        );
        let req = Request {
            binding: sibling,
            ..request(Read)
        };
        assert_eq!(guard.check(live(sibling), agent, req, None), Ok(()));
    }

    #[test]
    fn generation_stop_or_rollover_evicts_all_owner_connections_only() {
        let second = Binding {
            session_id: 2,
            grant_id: SECOND_GRANT,
            ..key()
        };
        let peer = Binding {
            session_id: 3,
            owner: other_owner(),
            grant_id: "00000000-0000-4000-8000-000000000003",
            ..key()
        };
        let roster = [session(key()), session(second), session(peer)];
        for stop in [
            Live::GenerationRevoked {
                tenant_id: 7,
                owner: key().owner,
                generation: key().generation,
            },
            Live::Active {
                binding: second,
                owner_generation: Generation(4),
                grants: Grants::default(),
            },
        ] {
            let mut guard = AgentConnectedAccessGuard::new(7, &roster).unwrap();
            assert_eq!(guard.observe(stop), Err(Revoked));
            assert_eq!(guard.sessions.len(), 1);
            assert_eq!(guard.observe(live(key())), Err(WrongBinding));
            assert_eq!(guard.observe(live(second)), Err(WrongBinding));
            assert_eq!(guard.observe(live(peer)), Ok(()));
        }
    }

    #[test]
    fn reject_invalid_ids_ambiguous_rosters_and_empty_authority() {
        let too_long = "a".repeat(513);
        let new = AgentConnectedAccessGuard::new;
        for tenant in [i64::MIN, -1, 0] {
            let invalid = Binding {
                tenant_id: tenant,
                ..key()
            };
            assert!(new(tenant, &[session(invalid)]).is_err());
            assert!(ActorId::new(tenant).is_err());
        }
        assert!(new(7, &[]).is_err());
        for invalid in [
            Binding {
                tenant_id: 8,
                ..key()
            },
            Binding {
                generation: Generation(0),
                ..key()
            },
            Binding {
                session_id: 0,
                ..key()
            },
            Binding {
                client_id: "",
                ..key()
            },
            Binding {
                client_id: "*",
                ..key()
            },
            Binding {
                client_id: "bad id",
                ..key()
            },
            Binding {
                client_id: &too_long,
                ..key()
            },
            Binding {
                grant_id: "",
                ..key()
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..key()
            },
            Binding {
                grant_id: "00000000-0000-4000-8000-00000000000A",
                ..key()
            },
        ] {
            assert!(new(7, &[session(invalid)]).is_err());
        }
        for collision in [
            key(),
            Binding {
                session_id: 2,
                owner: other_owner(),
                ..key()
            },
            Binding {
                session_id: 2,
                client_id: "other",
                ..key()
            },
            Binding {
                session_id: 2,
                generation: Generation(4),
                ..key()
            },
            Binding {
                grant_id: SECOND_GRANT,
                ..key()
            },
        ] {
            assert!(new(7, &[session(key()), session(collision)]).is_err());
        }
        let empty = Session {
            binding: key(),
            grants: Grants::default(),
        };
        assert!(matches!(new(7, &[empty]), Err(Forbidden)));
    }

    #[test]
    fn maximum_identifiers_and_roster_size_are_inclusive() {
        let client = "a".repeat(512);
        let binding = Binding {
            tenant_id: i64::MAX,
            owner: ActorId::new(i64::MAX).unwrap(),
            generation: Generation(u64::MAX),
            session_id: u64::MAX,
            client_id: &client,
            ..key()
        };
        let mut roster = vec![session(binding)];
        for id in 1..MAX_TENANT_SESSIONS {
            roster.push(session(Binding {
                session_id: id as u64,
                ..binding
            }));
        }
        let mut guard = AgentConnectedAccessGuard::new(i64::MAX, &roster).unwrap();
        assert_eq!(guard.observe(Live::SessionRevoked(binding)), Err(Revoked));
        assert_eq!(guard.sessions.len(), MAX_TENANT_SESSIONS - 1);
        roster.push(session(binding));
        assert!(matches!(
            AgentConnectedAccessGuard::new(i64::MAX, &roster),
            Err(Capacity)
        ));
    }

    #[test]
    fn diagnostics_hide_identity_and_approval_material() {
        let send = request(ExternalEgress);
        assert_eq!(format!("{:?}", key()), "Binding([redacted])");
        assert_eq!(
            format!("{send:?}"),
            "Request { action: ExternalEgress, .. }"
        );
        let proof = HumanApproval::verify(human(), send).unwrap();
        assert_eq!(
            format!("{proof:?}"),
            "HumanApproval(Request { action: ExternalEgress, .. })"
        );
    }
}
