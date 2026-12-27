//! One approved emergency account generation, serialized by the writer. Use
//! trusted account history, status, route classification and Unix seconds.
//! Persist terminal decisions even on denial. Commit the audit and rotation
//! obligation before releasing the one permitted emergency action. Never
//! recreate a consumed generation or expose internal denials to the client.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub use crate::break_glass_account_guard::{MAX_TICKET_BYTES, MAX_TTL_SECS};
pub const MAX_COOLDOWN_SECS: i64 = 86_400;
const MANAGE: &str = "access.policy_write";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account: ActorId,
    pub generation: Generation,
}

/// Most recent committed use of this account across rotations. Supply None
/// only for a verified first use. Missing history must fail closed upstream.
#[derive(Clone, Copy)]
pub struct PreviousUse {
    pub binding: Binding,
    pub used_at: i64,
    pub cooldown_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    pub cooldown_secs: i64,
}

#[derive(Clone, Copy)]
pub enum Status {
    Eligible,
    Ineligible,
    RotationRequired,
    Revoked,
    Expired,
    Suspended,
}

#[derive(Clone, Copy)]
pub enum Purpose {
    InteractiveEmergency,
    Routine,
    Api,
}

/// Resolve independently of the request, including the account's emergency
/// designation and approval. Only a currently approved account is Eligible.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
    pub purpose: Purpose,
}

#[derive(Clone, Copy)]
pub enum Action {
    Activate { ttl_secs: i64 },
    UseOnce,
}

/// Closed audit vocabulary. Activation alone grants no access.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditDescriptor {
    Activated { expires_at: i64 },
    UsedRotationRequired { cooldown_until: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidTicket,
    InvalidPolicy,
    InvalidTtl,
    InvalidTime,
    Cooldown,
    AlreadyActive,
    Inactive,
    RotationRequired,
    Revoked,
    Expired,
    Suspended,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (binding.account, binding.generation)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
        has: impl FnOnce(&str) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let tenant = binding.tenant_id;
        // An unrestricted assignment cannot lift an unrelated OU-only grant.
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[MANAGE]))
            || !has(MANAGE)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn ticket_digest(ticket: &str) -> Result<CtOutput<Sha256>, Denial> {
    // Use the MFA exemption ticket alphabet. No whitespace, format controls,
    // Unicode fillers or variation selectors can enter an incident token.
    let bytes = ticket.as_bytes();
    if bytes.len() > MAX_TICKET_BYTES
        || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Denial::InvalidTicket);
    }
    let digest = CtOutput::new(Sha256::digest(bytes));
    if digest == CtOutput::<Sha256>::new([0; 32].into()) {
        return Err(Denial::InvalidTicket);
    }
    Ok(digest)
}

enum Phase {
    Ready,
    Active {
        started_at: i64,
        expires_at: i64,
        cooldown_secs: i64,
        ticket: CtOutput<Sha256>,
    },
    Closed(Denial),
}

/// Fixed-size, non-cloneable state. Only a new, rotated generation can rearm.
pub struct Guard {
    binding: Binding,
    previous: Option<PreviousUse>,
    phase: Phase,
}

impl Guard {
    pub fn new(binding: Binding, previous: Option<PreviousUse>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if let Some(prior) = previous {
            if prior.binding.tenant_id != binding.tenant_id
                || prior.binding.account != binding.account
                || prior.binding.generation == Generation(0)
                || prior.binding.generation > binding.generation
            {
                return Err(Denial::Forbidden);
            }
            if prior.binding.generation == binding.generation {
                return Err(Denial::RotationRequired);
            }
            if prior.used_at < 0 {
                return Err(Denial::InvalidTime);
            }
            if !(1..=MAX_COOLDOWN_SECS).contains(&prior.cooldown_secs) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self {
            binding,
            previous,
            phase: Phase::Ready,
        })
    }

    fn close(&mut self, reason: Denial) -> Result<(), Denial> {
        self.phase = Phase::Closed(reason);
        Err(reason)
    }

    /// Timer and committed evidence hook. A matching terminal event takes
    /// effect even without principals, a valid policy or a working clock.
    /// Success here never authorizes an action.
    pub fn observe(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Phase::Closed(reason) = self.phase {
            return Err(reason);
        }
        match live.status {
            Status::RotationRequired => return self.close(Denial::RotationRequired),
            Status::Revoked => return self.close(Denial::Revoked),
            Status::Expired => return self.close(Denial::Expired),
            Status::Suspended => return self.close(Denial::Suspended),
            Status::Eligible | Status::Ineligible => {}
        }
        if matches!(self.phase, Phase::Active { expires_at, .. } if now >= expires_at) {
            return self.close(Denial::Expired);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_TTL_SECS).contains(&live.policy.max_ttl_secs)
            || !(1..=MAX_COOLDOWN_SECS).contains(&live.policy.cooldown_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let Phase::Active { started_at, .. } = self.phase {
            if now < started_at {
                return Err(Denial::InvalidTime);
            }
            if now.checked_sub(started_at).ok_or(Denial::InvalidTime)? >= live.policy.max_ttl_secs {
                return self.close(Denial::Expired);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals and the same audit token on both calls.
    pub fn apply(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        action: Action,
        ticket: &str,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.attempt(live, action, ticket, now, || {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                live.binding,
                |keys| admin.global_any(keys),
                |key| admin.has_permission(key),
            )
        })
    }

    fn attempt(
        &mut self,
        live: Live,
        action: Action,
        ticket: &str,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.observe(live, now)?;
        if !matches!(live.status, Status::Eligible)
            || !matches!(live.purpose, Purpose::InteractiveEmergency)
        {
            return Err(Denial::Forbidden);
        }
        if let Some(prior) = self.previous {
            // Neither rotation nor a policy change can shorten an existing cooldown.
            let cooldown = prior.cooldown_secs.max(live.policy.cooldown_secs);
            let until = prior
                .used_at
                .checked_add(cooldown)
                .ok_or(Denial::InvalidTime)?;
            if now < prior.used_at {
                return Err(Denial::InvalidTime);
            }
            if now < until {
                return Err(Denial::Cooldown);
            }
        }
        let digest = ticket_digest(ticket)?;
        match (action, &self.phase) {
            (Action::Activate { ttl_secs }, Phase::Ready) => {
                if !(1..=live.policy.max_ttl_secs).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let expires_at = now.checked_add(ttl_secs).ok_or(Denial::InvalidTime)?;
                // A grant must be usable immediately, including its rotation fence.
                now.checked_add(live.policy.cooldown_secs)
                    .ok_or(Denial::InvalidTime)?;
                authorize()?;
                self.phase = Phase::Active {
                    started_at: now,
                    expires_at,
                    cooldown_secs: live.policy.cooldown_secs,
                    ticket: digest,
                };
                Ok(AuditDescriptor::Activated { expires_at })
            }
            (
                Action::UseOnce,
                Phase::Active {
                    ticket,
                    cooldown_secs,
                    ..
                },
            ) => {
                let cooldown_until = now
                    .checked_add((*cooldown_secs).max(live.policy.cooldown_secs))
                    .ok_or(Denial::InvalidTime)?;
                authorize()?;
                if ticket != &digest {
                    return Err(Denial::InvalidTicket);
                }
                self.phase = Phase::Closed(Denial::RotationRequired);
                Ok(AuditDescriptor::UsedRotationRequired { cooldown_until })
            }
            (Action::Activate { .. }, Phase::Active { .. }) => Err(Denial::AlreadyActive),
            (Action::UseOnce, Phase::Ready) => Err(Denial::Inactive),
            (_, Phase::Closed(reason)) => Err(*reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::UseOnce;
    use AuditDescriptor::{Activated, UsedRotationRequired};

    const ACTIVATE: Action = Action::Activate { ttl_secs: 10 };
    const TICKET: &str = "INC-42";

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                account: ActorId::new(2).unwrap(),
                generation: Generation(5),
            },
            status: Status::Eligible,
            purpose: Purpose::InteractiveEmergency,
            policy: Policy {
                max_ttl_secs: 30,
                cooldown_secs: 60,
            },
        }
    }

    fn ready() -> Guard {
        Guard::new(live().binding, None).unwrap()
    }

    fn active() -> Guard {
        let mut guard = ready();
        assert_eq!(
            guard.attempt(live(), ACTIVATE, TICKET, 2, || Ok(())),
            Ok(Activated { expires_at: 12 })
        );
        guard
    }

    #[test]
    fn direct_account_and_admin_must_match_the_sealed_tenant_and_generation() {
        let b = live().binding;
        let classes = BTreeSet::from(["security".to_owned()]);
        let valid = || Authority {
            user: (b.account, b.generation),
            admin: (b.account, b.generation),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(&classes),
        };
        let other = (ActorId::new(3).unwrap(), b.generation);
        let stale = (b.account, Generation(4));
        for invalid in [
            Authority {
                user: other,
                admin: other,
                ..valid()
            },
            Authority {
                admin: other,
                ..valid()
            },
            Authority {
                admin: stale,
                ..valid()
            },
            Authority {
                user: stale,
                admin: stale,
                ..valid()
            },
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(8),
                ..valid()
            },
            Authority {
                guest: true,
                ..valid()
            },
            Authority {
                agent: true,
                ..valid()
            },
            Authority {
                impersonated: true,
                ..valid()
            },
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
        ] {
            assert_eq!(
                invalid.authorize(b, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        // When SoD enforcement is disabled (`enforced_classes: None`), valid admins pass.
        assert_eq!(
            Authority {
                enforced_classes: None,
                ..valid()
            }
            .authorize(b, |_| unreachable!(), |p| p == "access.policy_write"),
            Ok(())
        );
        for names in [
            vec![],
            vec!["audit"],
            vec!["security.read"],
            vec!["security", "system"],
        ] {
            let classes = names.into_iter().map(String::from).collect();
            let invalid = Authority {
                enforced_classes: Some(&classes),
                ..valid()
            };
            assert_eq!(
                invalid.authorize(b, |_| true, |_| true),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            valid().authorize(b, |_| unreachable!(), |p| p == "access.policy_write"),
            Ok(())
        );
        assert_eq!(
            valid().authorize(b, |_| true, |_| false),
            Err(Denial::Forbidden)
        );
        for auth in [
            Authority {
                roles: 2,
                ..valid()
            },
            Authority {
                admin_scope: None,
                ..valid()
            },
        ] {
            assert_eq!(
                auth.authorize(b, |_| false, |_| true),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                auth.authorize(b, |p| p == ["access.policy_write"], |_| true),
                Ok(())
            );
        }
    }

    #[test]
    fn only_one_emergency_use_and_no_ticket_substitution_or_extension() {
        let mut g = ready();
        assert_eq!(
            g.attempt(live(), UseOnce, TICKET, 0, || Ok(())),
            Err(Denial::Inactive)
        );
        for action in [ACTIVATE, UseOnce] {
            for l in [
                Live {
                    purpose: Purpose::Api,
                    ..live()
                },
                Live {
                    purpose: Purpose::Routine,
                    ..live()
                },
                Live {
                    status: Status::Ineligible,
                    ..live()
                },
            ] {
                assert_eq!(
                    g.attempt(l, action, TICKET, 2, || unreachable!()),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                g.attempt(live(), action, TICKET, 2, || Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
            if matches!(action, Action::Activate { .. }) {
                assert_eq!(
                    g.attempt(live(), action, TICKET, 2, || Ok(())),
                    Ok(Activated { expires_at: 12 })
                );
            }
        }
        assert_eq!(
            g.attempt(live(), ACTIVATE, TICKET, 3, || Ok(())),
            Err(Denial::AlreadyActive)
        );
        assert_eq!(
            g.attempt(live(), UseOnce, "INC-43", 3, || Ok(())),
            Err(Denial::InvalidTicket)
        );
        let mut relaxed = live();
        relaxed.policy.cooldown_secs = 1;
        assert_eq!(
            g.attempt(relaxed, UseOnce, TICKET, 11, || Ok(())),
            Ok(UsedRotationRequired { cooldown_until: 71 })
        );
        for action in [ACTIVATE, UseOnce] {
            for now in [-1, 2, 12, 71, i64::MAX] {
                assert_eq!(
                    g.attempt(live(), action, "", now, || unreachable!()),
                    Err(Denial::RotationRequired)
                );
            }
        }
    }

    #[test]
    fn matching_evidence_closes_before_any_other_check_and_first_reason_wins() {
        let b = live().binding;
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::RotationRequired, Denial::RotationRequired),
            (Status::Expired, Denial::Expired),
            (Status::Suspended, Denial::Suspended),
        ] {
            for mut g in [ready(), active()] {
                let mut l = Live {
                    status,
                    purpose: Purpose::Api,
                    ..live()
                };
                l.policy.max_ttl_secs = 0;
                let foreign = [
                    Binding { tenant_id: 8, ..b },
                    Binding {
                        generation: Generation(6),
                        ..b
                    },
                    Binding {
                        account: ActorId::new(3).unwrap(),
                        ..b
                    },
                ];
                for binding in foreign {
                    assert_eq!(
                        g.observe(Live { binding, ..l }, i64::MAX),
                        Err(Denial::Forbidden)
                    );
                }
                assert_eq!(g.observe(live(), 2), Ok(()));
                assert_eq!(
                    g.attempt(l, UseOnce, "", -1, || unreachable!()),
                    Err(denial)
                );
                for binding in foreign {
                    assert_eq!(g.observe(Live { binding, ..l }, -1), Err(Denial::Forbidden));
                }
                assert_eq!(
                    g.observe(
                        Live {
                            status: Status::Expired,
                            ..l
                        },
                        -1
                    ),
                    Err(denial)
                );
                assert_eq!(g.observe(live(), 2), Err(denial));
            }
        }
    }

    #[test]
    fn deadline_and_valid_shorter_policy_close_even_on_denied_requests() {
        let mut g = active();
        let mut l = live();
        l.policy.max_ttl_secs = 0;
        assert_eq!(g.observe(l, 11), Err(Denial::InvalidPolicy));
        assert_eq!(g.observe(live(), 1), Err(Denial::InvalidTime));
        assert_eq!(g.observe(live(), 2), Ok(()));
        l.status = Status::Ineligible;
        assert_eq!(
            g.attempt(l, UseOnce, "", 12, || unreachable!()),
            Err(Denial::Expired)
        );
        assert_eq!(g.observe(live(), 2), Err(Denial::Expired));

        let mut g = active();
        l.policy.max_ttl_secs = 3;
        l.policy.cooldown_secs = MAX_COOLDOWN_SECS + 1;
        assert_eq!(g.observe(l, 5), Err(Denial::InvalidPolicy));
        assert_eq!(g.observe(live(), 4), Ok(()));
        l.policy.cooldown_secs = 60;
        assert_eq!(g.observe(l, 5), Err(Denial::Expired));
        assert_eq!(g.observe(live(), -1), Err(Denial::Expired));
    }

    #[test]
    fn cooldown_survives_rotation_and_uses_stricter_duration() {
        let b = live().binding;
        let mut prior = PreviousUse {
            binding: Binding {
                generation: Generation(4),
                ..b
            },
            used_at: 10,
            cooldown_secs: 20,
        };
        for cooldown in [20, 90] {
            prior.cooldown_secs = cooldown;
            let mut g = Guard::new(b, Some(prior)).unwrap();
            let until = 10 + cooldown.max(60);
            assert_eq!(
                g.attempt(live(), ACTIVATE, TICKET, 9, || unreachable!()),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.attempt(live(), ACTIVATE, TICKET, until - 1, || unreachable!()),
                Err(Denial::Cooldown)
            );
            assert_eq!(
                g.attempt(live(), ACTIVATE, TICKET, until, || Ok(())),
                Ok(Activated {
                    expires_at: until + 10
                })
            );
        }
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(binding, None).err(), Some(Denial::Forbidden));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..prior.binding
            },
            Binding {
                account: ActorId::new(3).unwrap(),
                ..prior.binding
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(6),
                ..b
            },
        ] {
            assert_eq!(
                Guard::new(b, Some(PreviousUse { binding, ..prior })).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(
            Guard::new(
                b,
                Some(PreviousUse {
                    binding: b,
                    ..prior
                })
            )
            .err(),
            Some(Denial::RotationRequired)
        );
        prior.used_at = i64::MAX;
        let mut g = Guard::new(b, Some(prior)).unwrap();
        assert_eq!(
            g.attempt(live(), ACTIVATE, TICKET, 0, || unreachable!()),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn no_clamping_overflow_or_failed_attempt_mutation() {
        let mut g = ready();
        for value in [i64::MIN, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let mut l = live();
            l.policy.max_ttl_secs = value;
            assert_eq!(
                g.attempt(l, ACTIVATE, TICKET, 9, || unreachable!()),
                Err(Denial::InvalidPolicy)
            );
        }
        for value in [-1, 0, MAX_COOLDOWN_SECS + 1, i64::MAX] {
            let mut l = live();
            l.policy.cooldown_secs = value;
            assert_eq!(
                g.attempt(l, ACTIVATE, TICKET, 9, || unreachable!()),
                Err(Denial::InvalidPolicy)
            );
        }
        for ttl_secs in [-1, 0, 31, i64::MAX] {
            assert_eq!(
                g.attempt(
                    live(),
                    Action::Activate { ttl_secs },
                    TICKET,
                    9,
                    || unreachable!()
                ),
                Err(Denial::InvalidTtl)
            );
        }
        for now in [-1, i64::MAX - 10, i64::MAX] {
            assert_eq!(
                g.attempt(live(), ACTIVATE, TICKET, now, || unreachable!()),
                Err(Denial::InvalidTime)
            );
        }
        let mut l = live();
        l.policy.max_ttl_secs = MAX_TTL_SECS;
        l.policy.cooldown_secs = MAX_COOLDOWN_SECS;
        assert_eq!(
            g.attempt(
                l,
                Action::Activate {
                    ttl_secs: MAX_TTL_SECS
                },
                TICKET,
                0,
                || Ok(())
            ),
            Ok(Activated {
                expires_at: MAX_TTL_SECS
            })
        );
        let mut g = ready();
        let start = i64::MAX - 60;
        let _ = g
            .attempt(live(), ACTIVATE, TICKET, start, || Ok(()))
            .unwrap();
        assert_eq!(
            g.attempt(live(), UseOnce, TICKET, start + 1, || unreachable!()),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.attempt(live(), UseOnce, TICKET, start, || Ok(())),
            Ok(UsedRotationRequired {
                cooldown_until: i64::MAX
            })
        );
    }

    #[test]
    fn audit_inputs_are_bounded_tokens_and_outcomes_are_redacted() {
        let invalid = |ticket: &str| {
            let result = ready().attempt(live(), ACTIVATE, ticket, 0, || unreachable!());
            assert_eq!(result, Err(Denial::InvalidTicket));
            assert_eq!(format!("{result:?}"), "Err(InvalidTicket)");
        };
        for ticket in [
            "",
            " ",
            "a b",
            "a@example.invalid",
            "a\tb",
            "a\nb",
            "a\rb",
            "_",
        ] {
            invalid(ticket);
        }
        for c in [
            '\0',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            invalid(&format!("a{c}b"));
        }
        invalid(&"X".repeat(MAX_TICKET_BYTES + 1));
        let ticket = "X".repeat(MAX_TICKET_BYTES);
        let mut g = ready();
        assert_eq!(
            format!("{:?}", g.attempt(live(), ACTIVATE, &ticket, 0, || Ok(()))),
            "Ok(Activated { expires_at: 10 })"
        );
        assert_eq!(
            format!("{:?}", g.attempt(live(), UseOnce, &ticket, 0, || Ok(()))),
            "Ok(UsedRotationRequired { cooldown_until: 60 })"
        );
    }
}
