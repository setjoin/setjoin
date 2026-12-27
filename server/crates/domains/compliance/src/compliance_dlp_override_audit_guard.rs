//! In-memory preflight for a sender's policy-tip override. Keep one guard per
//! binding and serialize all of a tenant's guards against one TenantWindow.
//! Only PolicyTipOverride comes from the sender. Keep matched content upstream.
//!
//! Persist terminal evidence even on denial. Before delivery the writer must
//! recheck policy, authority, durable quotas and operation uniqueness and commit
//! the pinned audit with the send. Restarting loses this in-memory state.
#![forbid(unsafe_code)]

use crate::dlp_exchange_policy::{
    validate_override, Action, PolicyTipOverride, MAX_JUSTIFICATION_CHARS, MIN_JUSTIFICATION_CHARS,
};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::VecDeque;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
pub const MAX_TENANT_CHARGES: usize = 10_000;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Inclusive per-user limits. False positives also consume the overall budget.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_overrides: usize,
    pub max_false_positives: usize,
    pub max_justification_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_overrides: 100,
        max_false_positives: 100,
        max_justification_bytes: 4 * MAX_JUSTIFICATION_CHARS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_overrides).contains(&self.max_overrides)
            || !(1..=ceiling.max_false_positives).contains(&self.max_false_positives)
            || self.max_false_positives > self.max_overrides
            || !(MIN_JUSTIFICATION_CHARS..=ceiling.max_justification_bytes)
                .contains(&self.max_justification_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Classification {
    Unknown,
    Standard,
    Critical,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Fresh server evidence. Supply the strongest action and classification
/// across all matches. Resolve terminal evidence even if policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub action: Action,
    pub classification: Classification,
    /// Server-assigned identity of this message override attempt.
    pub operation: OperationId,
    /// Independently authenticated SHA-256 over the literal domain tag
    /// `b"setjoin/compliance/dlp-override/v1\0"`, then tenant, policy, user
    /// and generation (each 64-bit big-endian), the 16 operation bytes, one
    /// false-positive byte (0 or 1) and the exact justification UTF-8 bytes.
    pub audit_pin: Digest,
}

/// Only these fixed outcomes and denials are suitable for diagnostics.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum AuditRecord {
    Override,
    FalsePositive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Locked,
    Revoked,
    InvalidClock,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    Protected,
    InvalidJustification,
    InvalidAuditPin,
    Replay,
    OverrideLimit,
    FalsePositiveLimit,
    Capacity,
}

fn require_direct_user(
    binding: Binding,
    domain: Option<i64>,
    actor: ActorId,
    generation: Generation,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(binding.tenant_id)
        || actor != binding.user_id
        || generation == Generation(0)
        || generation != binding.generation
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct DlpOverrideAuditGuard {
    binding: Binding,
    ceiling: Policy,
    legal_hold: bool,
    locked: bool,
    revoked: bool,
}

impl DlpOverrideAuditGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            legal_hold: false,
            locked: false,
            revoked: false,
        })
    }

    /// Clockless, monotone observation. Even a previously revoked binding
    /// can acquire a higher-priority lock or legal hold.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.locked |= live.locked;
        self.revoked |= live.state == State::Revoked;
        if self.legal_hold {
            Err(Denial::LegalHold)
        } else if self.locked {
            Err(Denial::Locked)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else {
            Ok(())
        }
    }

    /// Sample trusted UTC Unix seconds under the tenant lock. Success charges
    /// the window once and confirms the supplied audit pin.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        window: &mut TenantWindow,
        live: Live,
        request: PolicyTipOverride<'_>,
        now: i64,
    ) -> Result<AuditRecord, Denial> {
        self.admit_with(window, live, request, now, |binding| {
            require_direct_user(
                binding,
                user.domain_id(),
                user.user(),
                user.generation(),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )
        })
    }

    fn admit_with(
        &mut self,
        window: &mut TenantWindow,
        live: Live,
        request: PolicyTipOverride<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<AuditRecord, Denial> {
        let observed = self.observe(live);
        if window.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(window.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(window.seconds)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if live.action != Action::OverrideWithJustification
            || live.classification != Classification::Standard
        {
            return Err(Denial::Protected);
        }
        validate_reason(request.justification, policy.max_justification_bytes)?;
        verify_pin(live, request)?;
        window.charge(
            Charge {
                user_id: self.binding.user_id,
                operation: live.operation,
                false_positive: request.false_positive,
                expires_at,
            },
            policy,
            now,
        )?;
        Ok(if request.false_positive {
            AuditRecord::FalsePositive
        } else {
            AuditRecord::Override
        })
    }
}

fn validate_reason(text: &str, max_bytes: usize) -> Result<(), Denial> {
    // The shared policy-tip validator checks the scalar bounds, Cc and Cf.
    // Inspect the entire original string, including both ends, before hashing.
    if text.len() > max_bytes
        || validate_override(Action::OverrideWithJustification, text).is_err()
        || text.chars().any(|ch| {
            (ch != ' ' && ch.is_whitespace())
                || matches!(ch,
                    '\u{034f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                    | '\u{180b}'..='\u{180f}' | '\u{2065}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}'
                    | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e0fff}')
        })
    {
        return Err(Denial::InvalidJustification);
    }
    Ok(())
}

fn verify_pin(live: Live, request: PolicyTipOverride<'_>) -> Result<(), Denial> {
    let pin = CtOutput::<Sha256>::new(live.audit_pin.0.into());
    if live.operation.0 == [0; 16] || pin == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidAuditPin);
    }
    let binding = live.binding;
    let actual = Sha256::new()
        .chain_update(b"setjoin/compliance/dlp-override/v1\0")
        .chain_update(binding.tenant_id.to_be_bytes())
        .chain_update(binding.policy_id.to_be_bytes())
        .chain_update(binding.user_id.get().to_be_bytes())
        .chain_update(binding.generation.0.to_be_bytes())
        .chain_update(live.operation.0)
        .chain_update([u8::from(request.false_positive)])
        .chain_update(request.justification.as_bytes())
        .finalize();
    if pin != CtOutput::new(actual) {
        return Err(Denial::InvalidAuditPin);
    }
    Ok(())
}

struct Charge {
    user_id: ActorId,
    operation: OperationId,
    false_positive: bool,
    expires_at: i64,
}

/// A fixed duration keeps expiries ordered across policy and session changes.
/// The tenant bound includes all users. Never evict unexpired charges.
pub struct TenantWindow {
    tenant_id: i64,
    seconds: i64,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl TenantWindow {
    pub fn new(tenant_id: i64, seconds: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_WINDOW_SECONDS).contains(&seconds) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            seconds,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    fn charge(&mut self, next: Charge, policy: Policy, now: i64) -> Result<(), Denial> {
        let expired = self.charges.partition_point(|c| c.expires_at <= now);
        let active = self.charges.iter().skip(expired);
        let user = active.clone().filter(|c| c.user_id == next.user_id);
        if user.clone().any(|c| c.operation == next.operation) {
            return Err(Denial::Replay);
        }
        if user.clone().count() >= policy.max_overrides {
            return Err(Denial::OverrideLimit);
        }
        if next.false_positive
            && user.filter(|c| c.false_positive).count() >= policy.max_false_positives
        {
            return Err(Denial::FalsePositiveLimit);
        }
        if active.len() >= MAX_TENANT_CHARGES {
            return Err(Denial::Capacity);
        }
        // A refusal must leave the previous clock and all its charges intact.
        if expired == 0 {
            self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        for _ in 0..expired {
            self.charges.pop_front();
        }
        self.charges.push_back(next);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const LIMITS: Policy = Policy {
        max_overrides: 2,
        max_false_positives: 1,
        max_justification_bytes: 64,
    };
    const REQUEST: PolicyTipOverride<'static> = PolicyTipOverride {
        justification: "Approved transfer",
        false_positive: false,
    };
    const FEEDBACK: PolicyTipOverride<'static> = PolicyTipOverride {
        false_positive: true,
        ..REQUEST
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            policy_id: 11,
            user_id: ActorId::new(42).unwrap(),
            generation: Generation(3),
        }
    }

    // Independent SHA-256 test vectors for REQUEST and FEEDBACK.
    fn live() -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            locked: false,
            state: State::Active,
            policy: Some(LIMITS),
            action: Action::OverrideWithJustification,
            classification: Classification::Standard,
            operation: OperationId([1; 16]),
            audit_pin: Digest::from_hex(
                "7b10339552ac3bc84d4f7470bd8cfe93474969f6c60d91f862b9c31f8f97a457",
            )
            .unwrap(),
        }
    }

    fn setup() -> (DlpOverrideAuditGuard, TenantWindow) {
        (
            DlpOverrideAuditGuard::new(binding(), LIMITS).unwrap(),
            TenantWindow::new(7, 10).unwrap(),
        )
    }

    fn direct(b: Binding) -> Result<(), Denial> {
        require_direct_user(
            b,
            Some(7),
            binding().user_id,
            Generation(3),
            false,
            None,
            None,
        )
    }

    #[test]
    fn binding_and_direct_sender_are_exact() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { policy_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                DlpOverrideAuditGuard::new(invalid, LIMITS),
                Err(BindingMismatch)
            ));
        }
        let other = ActorId::new(43).unwrap();
        let (actor, generation) = (b.user_id, b.generation);
        for (domain, user, epoch, guest, impersonator, grant) in [
            (None, actor, generation, false, None, None),
            (Some(8), actor, generation, false, None, None),
            (Some(7), other, generation, false, None, None),
            (Some(7), actor, Generation(0), false, None, None),
            (Some(7), actor, Generation(4), false, None, None),
            (Some(7), actor, generation, true, None, None),
            (Some(7), actor, generation, false, Some(other), None),
            (Some(7), actor, generation, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(b, domain, user, epoch, guest, impersonator, grant),
                Err(Forbidden)
            );
        }
        let (mut guard, mut window) = setup();
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 20, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((window.last_now, window.charges.len()), (0, 0));
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_reads_fences() {
        let b = binding();
        let (mut guard, _) = setup();
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 12, ..b },
            Binding {
                user_id: ActorId::new(43).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ];
        for binding in foreign {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    legal_hold: true,
                    ..live()
                }),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(live()), Ok(()));
        assert_eq!(
            guard.observe(Live {
                locked: true,
                ..live()
            }),
            Err(Locked)
        );
        for binding in foreign {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    legal_hold: true,
                    ..live()
                }),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(live()), Err(Locked));
    }

    #[test]
    fn fences_upgrade_before_clock_authority_policy_or_transient_state() {
        let (mut guard, mut window) = setup();
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            ..live()
        };
        let locked = Live {
            locked: true,
            ..revoked
        };
        let held = Live {
            legal_hold: true,
            ..locked
        };
        for (snapshot, reason) in [(revoked, Revoked), (locked, Locked), (held, LegalHold)] {
            assert_eq!(
                guard.admit_with(&mut window, snapshot, REQUEST, -1, |_| panic!(
                    "authorization ran"
                )),
                Err(reason)
            );
            let transient = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                guard.admit_with(&mut window, transient, REQUEST, i64::MAX, direct),
                Err(reason)
            );
            assert_eq!(guard.observe(live()), Err(reason));
        }
        let (mut guard, _) = setup();
        let mut other = TenantWindow::new(8, 10).unwrap();
        assert_eq!(
            guard.admit_with(&mut other, held, REQUEST, 0, direct),
            Err(BindingMismatch)
        );
        assert_eq!(guard.observe(live()), Err(LegalHold));
        assert!(guard.legal_hold && guard.locked && guard.revoked);
        assert!(window.charges.is_empty() && other.charges.is_empty());
    }

    #[test]
    fn only_an_explicit_standard_override_is_admissible() {
        let (mut guard, mut window) = setup();
        for action in [Action::Audit, Action::Notify, Action::Block] {
            assert_eq!(
                guard.admit_with(&mut window, Live { action, ..live() }, FEEDBACK, 20, direct),
                Err(Protected)
            );
        }
        for classification in [Classification::Critical, Classification::Unknown] {
            assert_eq!(
                guard.admit_with(
                    &mut window,
                    Live {
                        classification,
                        ..live()
                    },
                    REQUEST,
                    20,
                    direct
                ),
                Err(Protected)
            );
        }
        let quarantined = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            guard.admit_with(&mut window, quarantined, REQUEST, 20, direct),
            Err(Quarantined)
        );
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 0, direct),
            Ok(AuditRecord::Override)
        );
    }

    #[test]
    fn reason_checks_original_bytes_and_policy_tip_scalar_bounds() {
        let (mut guard, mut window) = setup();
        let reject = |text: &str| {
            assert_eq!(
                validate_reason(text, LIMITS.max_justification_bytes),
                Err(InvalidJustification)
            );
        };
        for text in ["", "          ", "12345 6789", &"x".repeat(65)] {
            reject(text);
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{000c}',
            '\u{007f}',
            '\u{0085}',
            '\u{009f}',
            '\u{00a0}',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2003}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2065}',
            '\u{2066}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(&format!("{ch}approved transfer"));
            reject(&format!("approved{ch}transfer"));
            reject(&format!("approved transfer{ch}"));
        }
        let reason = "文".repeat(10);
        assert_eq!(validate_reason(&reason, 30), Ok(()));
        assert_eq!(validate_reason(&reason, 29), Err(InvalidJustification));
        let max = Policy::MAX.max_justification_bytes;
        assert_eq!(validate_reason(&"文".repeat(500), max), Ok(()));
        assert_eq!(
            validate_reason(&"x".repeat(501), max),
            Err(InvalidJustification)
        );
        let blank = PolicyTipOverride {
            justification: "",
            ..FEEDBACK
        };
        assert_eq!(
            guard.admit_with(&mut window, live(), blank, 5, direct),
            Err(InvalidJustification)
        );
        assert!(window.charges.is_empty());
    }

    #[test]
    fn pins_cover_every_binding_field_operation_feedback_and_exact_bytes() {
        let b = binding();
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 12, ..b },
            Binding {
                user_id: ActorId::new(43).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            assert_eq!(
                verify_pin(Live { binding, ..live() }, REQUEST),
                Err(InvalidAuditPin)
            );
        }
        let (mut guard, mut window) = setup();
        let changed = PolicyTipOverride {
            justification: "Approved transfer ",
            ..REQUEST
        };
        for (snapshot, request) in [
            (
                Live {
                    audit_pin: Digest([0; 32]),
                    ..live()
                },
                REQUEST,
            ),
            (
                Live {
                    audit_pin: Digest([1; 32]),
                    ..live()
                },
                REQUEST,
            ),
            (
                Live {
                    operation: OperationId([2; 16]),
                    ..live()
                },
                REQUEST,
            ),
            (
                Live {
                    operation: OperationId([0; 16]),
                    ..live()
                },
                REQUEST,
            ),
            (live(), changed),
            (live(), FEEDBACK),
        ] {
            assert_eq!(
                guard.admit_with(&mut window, snapshot, request, 99, direct),
                Err(InvalidAuditPin)
            );
        }
        assert_eq!((window.last_now, window.charges.len()), (0, 0));
        let result = guard.admit_with(&mut window, live(), REQUEST, 10, direct);
        assert_eq!(format!("{result:?}"), "Ok(Override)");
    }

    #[test]
    fn policy_and_clock_failures_cannot_age_out_live_entries() {
        assert!(matches!(TenantWindow::new(0, 1), Err(BindingMismatch)));
        for seconds in [-1, 0, MAX_WINDOW_SECONDS + 1, i64::MAX] {
            assert!(matches!(TenantWindow::new(7, seconds), Err(InvalidPolicy)));
        }
        assert!(TenantWindow::new(7, MAX_WINDOW_SECONDS).is_ok());
        assert!(DlpOverrideAuditGuard::new(binding(), Policy::MAX).is_ok());
        for invalid in [
            Policy {
                max_overrides: usize::MAX,
                ..LIMITS
            },
            Policy {
                max_false_positives: 3,
                ..LIMITS
            },
            Policy {
                max_justification_bytes: usize::MAX,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                DlpOverrideAuditGuard::new(binding(), invalid),
                Err(InvalidPolicy)
            ));
        }
        let (mut guard, mut window) = setup();
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 5, direct),
            Ok(AuditRecord::Override)
        );
        for policy in [
            None,
            Some(Policy {
                max_overrides: 0,
                ..LIMITS
            }),
            Some(Policy {
                max_overrides: 3,
                ..LIMITS
            }),
            Some(Policy {
                max_false_positives: 0,
                ..LIMITS
            }),
            Some(Policy {
                max_false_positives: 2,
                ..LIMITS
            }),
            Some(Policy {
                max_justification_bytes: 9,
                ..LIMITS
            }),
            Some(Policy {
                max_justification_bytes: 65,
                ..LIMITS
            }),
        ] {
            assert_eq!(
                guard.admit_with(&mut window, Live { policy, ..live() }, REQUEST, 100, direct),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                guard.admit_with(&mut window, live(), REQUEST, now, direct),
                Err(InvalidClock)
            );
        }
        assert_eq!((window.last_now, window.charges.len()), (5, 1));
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 6, direct),
            Err(Replay)
        );
    }

    #[test]
    fn feedback_consumes_both_budgets_and_each_charge_expires_separately() {
        let (mut guard, mut window) = setup();
        let feedback = Live {
            operation: OperationId([2; 16]),
            audit_pin: Digest::from_hex(
                "a2e785494f812fa531506fde5156d30fb28a8a0c3fd330f264cf25f25d8f2783",
            )
            .unwrap(),
            ..live()
        };
        let another = Live {
            operation: OperationId([3; 16]),
            audit_pin: Digest::from_hex(
                "1dc8a9c28cfdc1f44d39db62926dad2652ded0aad51fe413d96352640d7bbacd",
            )
            .unwrap(),
            ..live()
        };
        assert_eq!(
            guard.admit_with(&mut window, feedback, FEEDBACK, 0, direct),
            Ok(AuditRecord::FalsePositive)
        );
        assert_eq!(
            guard.admit_with(&mut window, another, FEEDBACK, 1, direct),
            Err(FalsePositiveLimit)
        );
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 5, direct),
            Ok(AuditRecord::Override)
        );
        assert_eq!(
            guard.admit_with(&mut window, another, FEEDBACK, 9, direct),
            Err(OverrideLimit)
        );
        assert_eq!((window.last_now, window.charges.len()), (5, 2));
        assert_eq!(
            guard.admit_with(&mut window, another, FEEDBACK, 10, direct),
            Ok(AuditRecord::FalsePositive)
        );
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 14, direct),
            Err(Replay)
        );
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 15, direct),
            Ok(AuditRecord::Override)
        );
        assert_eq!(window.charges.len(), 2);
    }

    #[test]
    fn new_binding_shares_user_quota_but_never_inherits_another_bindings_fences() {
        let (mut guard, mut window) = setup();
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 0, direct),
            Ok(AuditRecord::Override)
        );
        assert_eq!(
            guard.observe(Live {
                locked: true,
                ..live()
            }),
            Err(Locked)
        );

        let next = Binding {
            policy_id: 12,
            generation: Generation(4),
            ..binding()
        };
        let policy = Policy {
            max_overrides: 1,
            ..LIMITS
        };
        let snapshot = Live {
            binding: next,
            policy: Some(policy),
            operation: OperationId([4; 16]),
            audit_pin: Digest::from_hex(
                "0862ccb6b3adc983765bfb7372ea49fbb671807463e9822117c8e6aa9c297ce5",
            )
            .unwrap(),
            ..live()
        };
        let mut renewed = DlpOverrideAuditGuard::new(next, policy).unwrap();
        let sender =
            |b| require_direct_user(b, Some(7), next.user_id, next.generation, false, None, None);
        assert_eq!(
            renewed.admit_with(&mut window, snapshot, REQUEST, 9, sender),
            Err(OverrideLimit)
        );
        assert_eq!(
            renewed.admit_with(&mut window, snapshot, REQUEST, 10, sender),
            Ok(AuditRecord::Override)
        );
        assert_eq!(guard.observe(live()), Err(Locked));
    }

    #[test]
    fn tenant_capacity_reclaims_only_expired_charges_and_replays_are_user_local() {
        let (mut guard, mut window) = setup();
        let other = ActorId::new(43).unwrap();
        let charge = |user_id, expires_at| Charge {
            user_id,
            operation: live().operation,
            false_positive: false,
            expires_at,
        };
        window.charge(charge(other, 10), LIMITS, 0).unwrap();
        assert_eq!(
            guard.admit_with(&mut window, live(), REQUEST, 0, direct),
            Ok(AuditRecord::Override)
        );
        assert_eq!(window.charge(charge(other, 11), LIMITS, 1), Err(Replay));
        for index in 2..MAX_TENANT_CHARGES {
            window
                .charges
                .push_back(charge(ActorId::new(100 + index as i64).unwrap(), 11));
        }
        let fresh = ActorId::new(44).unwrap();
        assert_eq!(window.charge(charge(fresh, 19), LIMITS, 9), Err(Capacity));
        assert_eq!(
            (window.last_now, window.charges.len()),
            (0, MAX_TENANT_CHARGES)
        );
        assert_eq!(window.charge(charge(fresh, 20), LIMITS, 10), Ok(()));
        assert_eq!(window.charges.len(), MAX_TENANT_CHARGES - 1);
        assert_eq!(window.charges.front().unwrap().expires_at, 11);
    }
}
