//! Stage B preflights for external message protection (#1060) and restricted
//! collaboration evidence (#1043). No I/O, provider activation or pilot admission.
//! Use independent server snapshots and a trusted clock. Recheck under the same
//! authority at use, including retries. Never take approvals from the request.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use std::fmt;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The generation changes on any revision, including envelope or ownership changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub object_id: i64,
    pub generation: Generation,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope").finish_non_exhaustive()
    }
}

/// Half-open interval in UTC Unix seconds. No open-ended grants.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Validity {
    pub valid_from: i64,
    pub expires_at: i64,
}

impl Validity {
    fn current(self, now: i64) -> bool {
        self.valid_from >= 0
            && self.expires_at <= MAX_UNIX_SECONDS
            && (self.valid_from..self.expires_at).contains(&now)
    }
}

struct Actor {
    tenant_id: i64,
    id: ActorId,
    generation: Generation,
}

impl Actor {
    fn from_user(user: &UserPrincipal) -> Option<Self> {
        Self::direct(
            user.domain_id(),
            user.user(),
            user.generation(),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )
    }

    fn direct(
        tenant: Option<i64>,
        id: ActorId,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
        agent_grant: Option<&str>,
    ) -> Option<Self> {
        let tenant_id = tenant?;
        if tenant_id <= 0
            || generation.0 == 0
            || guest
            || impersonator.is_some()
            || agent_grant.is_some()
        {
            return None;
        }
        Some(Self {
            tenant_id,
            id,
            generation,
        })
    }

    fn in_scope(&self, scope: Scope) -> bool {
        self.tenant_id == scope.tenant_id && scope.object_id > 0 && scope.generation.0 > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalEncryption {
    OmeEncryptOnly,
    OmeDoNotForward,
    PurviewTemplate,
    Unknown,
}

/// Effective policy for the complete resolved envelope, including blind recipients.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Requirement {
    pub message: Scope,
    pub owner_generation: Generation,
    pub encryption: ExternalEncryption,
}

impl fmt::Debug for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Requirement")
            .field("encryption", &self.encryption)
            .finish_non_exhaustive()
    }
}

/// Only a qualified provider can confirm enforcement for the exact message,
/// rights and final envelope. A label, header or local encryption is insufficient.
#[derive(Clone, Copy)]
pub enum Capability {
    Unsupported,
    Unavailable,
    Confirmed {
        requirement: Requirement,
        validity: Validity,
    },
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Capability").finish_non_exhaustive()
    }
}

/// The proposed transport must stop on any protection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Mandatory(ExternalEncryption),
    Plaintext,
    AllowPlaintextFallback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InteropDenial {
    Forbidden,
    Unsupported,
    Unavailable,
    Downgrade,
}

/// Success clears only the mandatory protection step. Every error stops delivery.
/// Discard the plan if application fails. Never retry using plaintext.
pub fn check_external_encryption(
    user: &UserPrincipal,
    required: Requirement,
    capability: Option<Capability>,
    route: Route,
    now: i64,
) -> Result<ExternalEncryption, InteropDenial> {
    Actor::from_user(user)
        .ok_or(InteropDenial::Forbidden)?
        .check_encryption(required, capability, route, now)
}

impl Actor {
    fn check_encryption(
        &self,
        required: Requirement,
        capability: Option<Capability>,
        route: Route,
        now: i64,
    ) -> Result<ExternalEncryption, InteropDenial> {
        if !self.in_scope(required.message)
            || self.id != required.message.owner_id
            || self.generation != required.owner_generation
        {
            return Err(InteropDenial::Forbidden);
        }
        match required.encryption {
            ExternalEncryption::OmeEncryptOnly | ExternalEncryption::OmeDoNotForward => {}
            ExternalEncryption::PurviewTemplate | ExternalEncryption::Unknown => {
                return Err(InteropDenial::Unsupported);
            }
        }
        match capability {
            Some(Capability::Unsupported) => return Err(InteropDenial::Unsupported),
            Some(Capability::Confirmed {
                requirement,
                validity,
            }) if requirement == required && validity.current(now) => {}
            _ => return Err(InteropDenial::Unavailable),
        }
        if route != Route::Mandatory(required.encryption) {
            return Err(InteropDenial::Downgrade);
        }
        Ok(required.encryption)
    }
}

/// SP-0 actions are independent. Only the owner can record or withdraw.
/// Review requires another actor. None grants product access or export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceAction {
    Record,
    Review,
    Withdraw,
}

/// Pin the scenario, site, role, build, switches and result in a server-computed
/// context digest. For Record use the reserved identity and proposed evidence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Evidence {
    pub scope: Scope,
    pub context_digest: Digest,
    pub validity: Validity,
}

impl fmt::Debug for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evidence").finish_non_exhaustive()
    }
}

/// Current policy for one evidence item, including the authoritative approval
/// reference and the independently assigned approver in this tenant.
#[derive(Clone, Copy)]
pub struct EvidencePolicy {
    pub evidence: Evidence,
    pub withdrawn: bool,
    pub approval_id: i64,
    pub approver_id: ActorId,
}

impl fmt::Debug for EvidencePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvidencePolicy").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Revoked,
}

/// Authenticated decision from the current approval store. The actor is the
/// sole grantee. No wildcard, inherited administrator or tenant-wide grant.
#[derive(Clone, Copy)]
pub struct Approval {
    pub id: i64,
    pub approver_id: ActorId,
    pub actor_id: ActorId,
    pub actor_generation: Generation,
    pub evidence: Evidence,
    pub action: EvidenceAction,
    pub validity: Validity,
    pub state: ApprovalState,
}

impl fmt::Debug for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceDenial {
    Forbidden,
    NotApproved,
    NotCurrent,
}

/// Recompute the actual target's context independently of policy and approval.
/// Take the action from the handler. Never reuse evidence across scenarios.
/// Missing or ambiguous live authority must be supplied as None.
pub fn check_evidence_access(
    user: &UserPrincipal,
    target: Evidence,
    action: EvidenceAction,
    policy: Option<&EvidencePolicy>,
    approval: Option<&Approval>,
    now: i64,
) -> Result<(), EvidenceDenial> {
    Actor::from_user(user)
        .ok_or(EvidenceDenial::Forbidden)?
        .check_evidence(target, action, policy, approval, now)
}

impl Actor {
    fn check_evidence(
        &self,
        target: Evidence,
        action: EvidenceAction,
        policy: Option<&EvidencePolicy>,
        approval: Option<&Approval>,
        now: i64,
    ) -> Result<(), EvidenceDenial> {
        let policy = policy.ok_or(EvidenceDenial::Forbidden)?;
        let evidence = policy.evidence;
        let role_matches = match action {
            EvidenceAction::Record | EvidenceAction::Withdraw => self.id == target.scope.owner_id,
            EvidenceAction::Review => self.id != target.scope.owner_id,
        };
        if !self.in_scope(target.scope)
            || !role_matches
            || target != evidence
            || evidence.context_digest == Digest([0; 32])
        {
            return Err(EvidenceDenial::Forbidden);
        }
        let approval = approval.ok_or(EvidenceDenial::NotApproved)?;
        if approval.id <= 0
            || approval.id != policy.approval_id
            || approval.approver_id != policy.approver_id
            || approval.approver_id == self.id
            || approval.actor_id != self.id
            || approval.actor_generation != self.generation
            || approval.evidence != evidence
            || approval.action != action
            || approval.state != ApprovalState::Approved
        {
            return Err(EvidenceDenial::NotApproved);
        }
        if policy.withdrawn || !evidence.validity.current(now) || !approval.validity.current(now) {
            return Err(EvidenceDenial::NotCurrent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
