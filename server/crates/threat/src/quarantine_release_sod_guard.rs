//! In-memory preflight for an admin quarantine release. Use trusted UTC Unix
//! seconds and one authenticated request per vote. Load the pending row and
//! tenant policy independently of the votes. Only audit descriptors and denial
//! codes are suitable for logs.
//!
//! The writer must recheck live grants, policy, pending content and deadlines,
//! consume the request once and commit release and audit in one transaction.
//! This module performs no I/O and grants no cross-process replay protection.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const APPROVAL_TTL_SECONDS: i64 = 300;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub item_id: i64,
    pub sha256_digest: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256_digest.into())
    }

    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.item_id <= 0
            || self.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.item_id == other.item_id
            && self.digest() == other.digest()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Spam,
    ConfirmedMalware,
    ConfirmedRansomware,
    /// Includes missing, conflicting and unsupported evidence.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Standard,
    BreakGlass,
}

/// Current authoritative row and effective policy for its tenant.
pub struct PendingItem {
    pub binding: Binding,
    pub verdict: Verdict,
    pub quarantined_at: i64,
    pub expires_at: i64,
    pub allow_break_glass: bool,
}

/// The exact operation presented to each admin for explicit approval.
#[derive(Clone, Copy)]
pub struct Request {
    /// Unique server-issued ID, never reused for another release attempt.
    pub request_id: i64,
    pub binding: Binding,
    pub verdict: Verdict,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidBinding,
    InvalidRequest,
    InvalidTime,
    Expired,
    UnknownVerdict,
    BreakGlassRequired,
    BreakGlassDisabled,
    SecondApprovalRequired,
    SelfApproval,
    ApprovalMismatch,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct AuditDescriptor {
    pub verdict: Verdict,
    pub mode: Mode,
    pub dual_approval: bool,
}

/// Opaque, non-cloneable vote. A change of session for the same actor
/// cannot supply an independent second approval.
pub struct Approval {
    actor: ActorId,
    request: Request,
    approved_at: i64,
    expires_at: i64,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn security_class_allowed(enforced: bool, classes: &BTreeSet<String>) -> bool {
    !enforced || (classes.len() == 1 && classes.contains("security"))
}

impl Approval {
    /// Both principals must come from the same live admission.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request,
        now: i64,
    ) -> Result<Self, Denial> {
        require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
        Self::verify(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.domain_id(),
            request,
            now,
            |required| {
                admin.require_global_permission(required).is_ok()
                    && security_class_allowed(admin.sod_enforced(), admin.active_sod_classes())
            },
        )
    }

    fn verify(
        user: (ActorId, Generation),
        admin: (ActorId, Generation),
        tenant: Option<i64>,
        request: Request,
        now: i64,
        has_global: impl FnOnce(&[&str]) -> bool,
    ) -> Result<Self, Denial> {
        request.binding.validate()?;
        let (actor, generation) = user;
        if user != admin || generation.0 == 0 || tenant != Some(request.binding.tenant_id) {
            return Err(Denial::Forbidden);
        }
        if request.request_id <= 0 {
            return Err(Denial::InvalidRequest);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(APPROVAL_TTL_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if !has_global(&["security.write"]) {
            return Err(Denial::Forbidden);
        }
        match (request.verdict, request.mode) {
            (Verdict::Unknown, _) => return Err(Denial::UnknownVerdict),
            (Verdict::ConfirmedMalware | Verdict::ConfirmedRansomware, Mode::Standard) => {
                return Err(Denial::BreakGlassRequired);
            }
            (Verdict::Spam, _)
            | (Verdict::ConfirmedMalware | Verdict::ConfirmedRansomware, Mode::BreakGlass) => {}
        }
        Ok(Self {
            actor,
            request,
            approved_at: now,
            expires_at,
        })
    }

    fn check(&self, item: &PendingItem, now: i64) -> Result<(), Denial> {
        if !self.request.binding.matches(item.binding) || self.request.verdict != item.verdict {
            return Err(Denial::ApprovalMismatch);
        }
        if !(item.quarantined_at..=now).contains(&self.approved_at) {
            return Err(Denial::InvalidTime);
        }
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

/// Consume every supplied vote, including an optional second standard vote.
/// Both break-glass votes must independently name the same operation.
pub fn authorize_release(
    item: &PendingItem,
    first: Approval,
    second: Option<Approval>,
    now: i64,
) -> Result<AuditDescriptor, Denial> {
    item.binding.validate()?;
    if now < 0 || item.quarantined_at < 0 || item.expires_at <= item.quarantined_at {
        return Err(Denial::InvalidTime);
    }
    first.check(item, now)?;
    if now >= item.expires_at {
        return Err(Denial::Expired);
    }
    let request = first.request;
    if request.mode == Mode::BreakGlass && !item.allow_break_glass {
        return Err(Denial::BreakGlassDisabled);
    }
    if let Some(other) = &second {
        other.check(item, now)?;
        if other.actor == first.actor {
            return Err(Denial::SelfApproval);
        }
        if other.request.request_id != request.request_id || other.request.mode != request.mode {
            return Err(Denial::ApprovalMismatch);
        }
    } else if request.mode == Mode::BreakGlass {
        return Err(Denial::SecondApprovalRequired);
    }
    Ok(AuditDescriptor {
        verdict: item.verdict,
        mode: request.mode,
        dual_approval: second.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        item_id: 42,
        sha256_digest: [0xab; 32],
    };
    const STANDARD: Request = Request {
        request_id: 83,
        binding: BINDING,
        verdict: Verdict::Spam,
        mode: Mode::Standard,
    };
    const EMERGENCY: Request = Request {
        verdict: Verdict::ConfirmedMalware,
        mode: Mode::BreakGlass,
        ..STANDARD
    };

    fn item(verdict: Verdict) -> PendingItem {
        PendingItem {
            binding: BINDING,
            verdict,
            quarantined_at: 0,
            expires_at: 600,
            allow_break_glass: true,
        }
    }

    fn identity(id: i64) -> (ActorId, Generation) {
        (ActorId::new(id).unwrap(), Generation(1))
    }

    fn approve(id: i64, request: Request, now: i64) -> Result<Approval, Denial> {
        let user = identity(id);
        Approval::verify(user, user, Some(7), request, now, |required| {
            required == ["security.write"]
        })
    }

    fn vote(id: i64, request: Request) -> Approval {
        approve(id, request, 0).unwrap()
    }

    #[test]
    fn only_direct_users_with_exact_global_security_write() {
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, agent) in [
            (true, None, None),
            (false, Some(identity(2).0), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        let user = identity(1);
        for grant in [
            "security.read",
            "mail.security",
            "security.*",
            "security.write.extra",
        ] {
            let result = Approval::verify(user, user, Some(7), STANDARD, 0, |required| {
                required.contains(&grant)
            });
            assert_eq!(result.err(), Some(Denial::Forbidden));
        }
        let security = BTreeSet::from(["security".to_owned()]);
        assert!(security_class_allowed(true, &security));
        assert!(security_class_allowed(false, &BTreeSet::new()));
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["security".to_owned(), "system".to_owned()]),
        ] {
            assert!(!security_class_allowed(true, &classes));
        }
    }

    #[test]
    fn invalid_authority_binding_and_clock_fail_before_permission_lookup() {
        let user = identity(1);
        let zero = (user.0, Generation(0));
        let other_session = (user.0, Generation(2));
        let no_lookup = |_: &[&str]| -> bool { panic!("unexpected permission lookup") };
        for (principal, admin, tenant) in [
            (user, identity(2), Some(7)),
            (user, other_session, Some(7)),
            (zero, zero, Some(7)),
            (user, user, None),
            (user, user, Some(8)),
        ] {
            assert_eq!(
                Approval::verify(principal, admin, tenant, STANDARD, 0, no_lookup).err(),
                Some(Denial::Forbidden)
            );
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                item_id: -1,
                ..BINDING
            },
            Binding {
                sha256_digest: [0; 32],
                ..BINDING
            },
        ] {
            let request = Request {
                binding,
                ..STANDARD
            };
            assert_eq!(
                Approval::verify(user, user, Some(7), request, 0, no_lookup).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let invalid = Request {
            request_id: 0,
            ..STANDARD
        };
        assert_eq!(
            Approval::verify(user, user, Some(7), invalid, 0, no_lookup).err(),
            Some(Denial::InvalidRequest)
        );
        for now in [-1, i64::MAX] {
            assert_eq!(
                Approval::verify(user, user, Some(7), STANDARD, now, no_lookup).err(),
                Some(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn standard_release_has_only_fixed_audit_fields() {
        let mut pending = item(Verdict::Spam);
        pending.allow_break_glass = false;
        let audit = authorize_release(&pending, vote(1, STANDARD), None, 0).unwrap();
        assert_eq!(
            format!("{audit:?}"),
            "AuditDescriptor { verdict: Spam, mode: Standard, dual_approval: false }"
        );
        for mode in [Mode::Standard, Mode::BreakGlass] {
            let unknown = Request {
                verdict: Verdict::Unknown,
                mode,
                ..STANDARD
            };
            assert_eq!(approve(1, unknown, 0).err(), Some(Denial::UnknownVerdict));
        }
    }

    #[test]
    fn confirmed_threats_require_policy_and_two_distinct_explicit_votes() {
        for verdict in [Verdict::ConfirmedMalware, Verdict::ConfirmedRansomware] {
            let request = Request {
                verdict,
                ..EMERGENCY
            };
            let ordinary = Request {
                verdict,
                ..STANDARD
            };
            assert_eq!(
                approve(1, ordinary, 0).err(),
                Some(Denial::BreakGlassRequired)
            );
            let mut pending = item(verdict);
            let release =
                |item: &PendingItem, second| authorize_release(item, vote(1, request), second, 1);
            assert_eq!(release(&pending, None), Err(Denial::SecondApprovalRequired));
            let same_actor = (identity(1).0, Generation(2));
            let repeat =
                Approval::verify(same_actor, same_actor, Some(7), request, 1, |_| true).unwrap();
            assert_eq!(release(&pending, Some(repeat)), Err(Denial::SelfApproval));
            pending.allow_break_glass = false;
            assert_eq!(
                release(&pending, Some(vote(2, request))),
                Err(Denial::BreakGlassDisabled)
            );
            pending.allow_break_glass = true;
            assert_eq!(
                release(&pending, Some(vote(2, request))),
                Ok(AuditDescriptor {
                    verdict,
                    mode: Mode::BreakGlass,
                    dual_approval: true
                })
            );
        }
    }

    #[test]
    fn both_votes_must_match_live_content_verdict_and_operation() {
        let mut pending = item(EMERGENCY.verdict);
        let release = |item: &PendingItem, second| {
            authorize_release(item, vote(1, EMERGENCY), Some(second), 1)
        };
        let mut changed = BINDING.sha256_digest;
        changed[31] ^= 1;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                item_id: 43,
                ..BINDING
            },
            Binding {
                sha256_digest: changed,
                ..BINDING
            },
        ] {
            pending.binding = binding;
            assert_eq!(
                release(&pending, vote(2, EMERGENCY)),
                Err(Denial::ApprovalMismatch)
            );
            pending.binding = BINDING;
            let user = identity(2);
            let request = Request {
                binding,
                ..EMERGENCY
            };
            let second =
                Approval::verify(user, user, Some(binding.tenant_id), request, 0, |_| true)
                    .unwrap();
            assert_eq!(release(&pending, second), Err(Denial::ApprovalMismatch));
        }
        for request in [
            Request {
                request_id: 84,
                ..EMERGENCY
            },
            Request {
                verdict: Verdict::ConfirmedRansomware,
                ..EMERGENCY
            },
        ] {
            assert_eq!(
                release(&pending, vote(2, request)),
                Err(Denial::ApprovalMismatch)
            );
        }
        assert_eq!(
            authorize_release(&pending, vote(1, STANDARD), None, 1),
            Err(Denial::ApprovalMismatch)
        );
        let mixed = Request {
            mode: Mode::BreakGlass,
            ..STANDARD
        };
        assert_eq!(
            authorize_release(
                &item(Verdict::Spam),
                vote(1, STANDARD),
                Some(vote(2, mixed)),
                1
            ),
            Err(Denial::ApprovalMismatch)
        );
    }

    #[test]
    fn neither_vote_can_extend_the_other_or_the_quarantine_deadline() {
        let mut pending = item(EMERGENCY.verdict);
        let release = |item: &PendingItem, a, b, now| {
            let first = approve(1, EMERGENCY, a).unwrap();
            let second = approve(2, EMERGENCY, b).unwrap();
            authorize_release(item, first, Some(second), now)
        };
        assert!(release(&pending, 0, 1, 299).is_ok());
        for (a, b) in [(0, 1), (1, 0)] {
            assert_eq!(release(&pending, a, b, 300), Err(Denial::Expired));
            assert_eq!(release(&pending, a, b, 0), Err(Denial::InvalidTime));
        }
        assert_eq!(release(&pending, 0, 0, -1), Err(Denial::InvalidTime));
        pending.quarantined_at = 1;
        assert_eq!(release(&pending, 0, 1, 1), Err(Denial::InvalidTime));
        pending.expires_at = 2;
        assert!(release(&pending, 1, 1, 1).is_ok());
        assert_eq!(release(&pending, 1, 1, 2), Err(Denial::Expired));
        pending.expires_at = 1;
        assert_eq!(release(&pending, 1, 1, 1), Err(Denial::InvalidTime));
    }
}
